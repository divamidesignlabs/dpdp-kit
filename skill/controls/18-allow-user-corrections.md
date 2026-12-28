# Control 18: Allow User Corrections (let a person correct, complete and update their data, and pass it on)

**DPDP:** Act s.12(1)–(2), s.8(3); Rules r.9, r.14(1)–(2). Official text: `../reference/dpdp-law.md`
**Type:** Feature
**Applies when:** Data given with consent or under s.7(a) (s.12). For data held only on other s.7 grounds (for example s.7(i)), the request route is recommended practice: build it by choice and its rules are then (policy). The s.8(3) accuracy duty applies always.
**Bindings:** `identityVerifier`, `notifier`, `requestRegister`, `auditRecorder`, `authorizationGuard`, `rateLimiter`, `contactSource`, `dataInventory`, `recipientRegister`, `correctionFieldRules`, `correctionStore`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 06 SSO and MFA, 07 Role-based access, 12 Rate limits, 13 CRUD logs, 17 Delete pipeline, 20 DPO details, 31 Run a rights and grievance desk

## Requirement

What the law asks: the person has the right to "correction, completion, updating" of their data (s.12(1)). On
request the fiduciary "shall" correct inaccurate or misleading data, complete incomplete data and update it (s.12(2)).
Where data is likely to be used for a decision that affects the person, or disclosed to another fiduciary, the
fiduciary must ensure it is "complete, accurate and consistent" (s.8(3)). The means to make a request and the
identifier needed are published (r.14(1)), and every reply names the contact person (r.9). Penalty: up to ₹50 crore
(Schedule, item 7). No period is set by law for the reply.
What the control means in the app: a person can correct, complete or update their own data, either at once or
through a reviewed request. Nothing is refused because the app cannot edit a field: it goes to review. Every change
leaves a protected history, reaches every copy and recipient, and the person is told, with the contact.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Route per field** — options: at once / by reviewed request. Default: profile fields at once; identity, contact and any field used in a decision about the person by request, because s.8(3) puts accuracy of decision data on the fiduciary.
- **D2 Fields the app cannot edit directly** (held by a source system, derived, or verified from a document) — options: route to the owner of the source / recalculate / record a dispute note. Default: route to a reviewer who corrects at the source or recalculates, and if the data is accurate, declines with a reason; never refuse at intake.
- **D3 Sign-in and recovery details** — options: code to the current and the new contact / current password plus code to the new contact. Default: code to both, because a stolen session must not be able to move the account (see 06).
- **D4 Review** — options: one reviewer / two reviewers for named fields. Default: one reviewer other than the requester, and two distinct reviewers for fields used in decisions about the person (policy).
- **D5 Evidence** — options: document required for named fields / never. Default: only for fields verified from a document; the upload is erased through 17 once decided.
- **D6 History content** — options: old and new values encrypted with a key ID / field names and times only. Default: encrypted values with a key ID, because a dispute needs the old value.
- **D7 Staff acting for the person** — options: allowed with identity check and reason / not allowed. Default: allowed after `identityVerifier` confirms the person, with the reason recorded; a nominee acts only on death or incapacity (see 31).
- **D8 Who receives corrections** — options: every copy and recipient / internal copies only. Default: every store in `dataInventory` and every recipient in `recipientRegister` that received the field, because s.8(3) covers disclosed data.

## Rules

**Scope**
- The person can ask to correct inaccurate or misleading data, complete incomplete data, and update data. (s.12(2))
- The request route and the identifier it needs are published; the published wording is owned by 31. (r.14(1))
- A request is declined only when review finds the data already accurate, complete and current, and the reason is recorded. (s.12(2))
- A field the app cannot edit directly goes to review (D2), never to a refusal. (s.12(2))

**Who may act**
- A person changes only their own data; identity comes from the session through `authorizationGuard`, never from the request body. (see 07)
- Staff act for a person only with a role that permits it (see 07) and after `identityVerifier` confirms the person, with a recorded reason and both IDs audited. (policy)
- A change to a sign-in or recovery detail is confirmed through the current and the new contact. (OWASP)
- Request creation is rate-limited per person; the numbers are owned by 12. (see 12)

**Fields and review**
- The server accepts only fields in `correctionFieldRules`, validates every value, and applies the same checks on every route. (OWASP)
- A reviewer never decides their own request, and D4 fields need two distinct reviewers. (policy)

**Apply and pass on**
- An approved change and its history entry are written in one transaction; the entry holds request ID, field, old and new values encrypted with a key ID, reason, requester, reviewers and time. History is append-only and readable only by the reviewer role; a value that fails to decrypt raises an alert to `alertSink` and is never shown as empty. Keys: see 26. (policy)
- Each decision writes an `auditRecorder` event with the canonical fields and no values. (see 13)
- A correction reaches every copy and recipient in D8 when the data is used for a decision or disclosed. (s.8(3))

**Telling the person**
- The person gets a receipt with a reference, then the outcome with any reason, through `notifier`. (policy)
- Every reply includes the contact from `contactSource`. (r.9)
- 18 takes the `requestId` from 31, or calls `requestRegister.open` once if it is the intake point, and uses only the conventions statuses and outcomes; the reply period: see 31. (see 31)

## Implementation steps

1. List every field holding personal data from `dataInventory` and write `correctionFieldRules`: route, validation,
   reviewers needed, source owner, key ID (D1, D2, D4, D6). Ask D1–D8.
2. Build intake: take the `requestId` from 31, or if 18 is the intake point call `rateLimiter.consume("rights-request", subjectId)` and `requestRegister.open({ type: "correction", subjectId, channel })` once; receipt through `notifier` with `contactSource`.
3. Add `identityVerifier` for sign-in details (D3) and staff-assisted requests (D7).
4. Build the review queue behind `authorizationGuard` with the separation and two-reviewer checks.
5. Build `correctionStore`: value and history in one transaction; then push the change to the D8 copies and recipients.
6. Write audit events with `auditRecorder` and time from `clockSource`; route decrypt failures to `alertSink`; remove any second edit route that skips checks.

## Correct pattern

```typescript
// Illustrative TypeScript: adapt to the host stack using the bindings.
async function reviewCorrection(reviewer: StaffSession, requestId: string, approve: boolean, reason: string) {
  await authorizationGuard.require(reviewer, "correction:review");        // a role check, not ownership
  const req = await correctionStore.pending(requestId);                   // requestId from 31 or open()
  if (!req) throw new NotFound();
  if (req.requesterId === reviewer.actorId || req.reviewerIds.includes(reviewer.actorId))
    throw new Forbidden();                                                 // not your own, not twice
  const rule = correctionFieldRules.get(req.field);
  const reviewerIds = [...req.reviewerIds, reviewer.actorId];
  if (approve && reviewerIds.length < rule.reviewersNeeded) {
    await correctionStore.addReviewer(requestId, reviewer.actorId);       // waits for a second reviewer
    return requestRegister.update(requestId, { status: "in_progress" });
  }
  if (approve) {
    await correctionStore.applyWithHistory({ requestId, subjectId: req.subjectId, field: req.field,
      newValue: rule.validate(req.newValue), keyId: rule.keyId,            // old and new encrypted
      reason, requesterId: req.requesterId, reviewerIds, at: clockSource.now() });
    await correctionStore.propagate(req.subjectId, req.field);             // D8 copies and recipients
  }
  await requestRegister.close(requestId, approve ? "fulfilled" : "refused");
  await auditRecorder.write({ eventType: approve ? "data.update" : "request.close", outcome: "success",
    actorId: reviewer.actorId, actorType: "staff", subjectId: req.subjectId, requestId,
    changedFields: approve ? [req.field] : [] });                          // names only, no values
  await notifier.send(req.subjectId, approve ? "correction.done" : "correction.declined",
    { requestId, reason, contact: await contactSource.current() });       // r.9
}
```

## Bad pattern

```typescript
async function approveCorrection(session: Session, requestId: string) {
  const req = await correctionStore.pending(requestId);
  if (req.requesterId !== session.userId) throw new NotFound();          // BAD: reviewer must own it, so only self-approval works
  if (correctionFieldRules.get(req.field).mode === "immutable") throw new Forbidden(); // BAD: refuses an s.12(2) request
  await correctionStore.apply(req);                                       // BAD: no reason, requester or key ID in history
}
```

## Verify

- [ ] Submit a correction, a completion (fill an empty field) and an update: each is accepted and tracked.
- [ ] The published privacy or help page shows how to request a correction and which identifier to give.
- [ ] Request a change to a source-held or derived field: it enters review, not a refusal; a decline carries a reason.
- [ ] As person A, submit a correction for person B's ID: the response matches a missing record.
- [ ] Staff submit for a person without an `identityVerifier` pass: refused; with one, the audit event shows `actorType` staff and a reason.
- [ ] Change email or phone without the codes to the current and new contacts: refused.
- [ ] Submit requests past the limit set in control 12 (default 5 per day): the extra one is throttled.
- [ ] Send an unlisted field or an invalid value straight to the API: refused.
- [ ] Approve your own request: refused. Approve a D4 field with one reviewer: it stays in review until a second, different reviewer approves.
- [ ] Open the history of an applied correction: request ID, field, encrypted old and new values, key ID, reason, requester, reviewers and time are present; a failure leaves value and history unchanged. An UPDATE on a history row is refused, a non-reviewer cannot read history, and a history value with a broken key ID raises an alert instead of showing blank.
- [ ] Grep audit events for the corrected values: none found.
- [ ] After approval, every D8 copy and a test recipient feed show the new value.
- [ ] The person receives a receipt on submit and an outcome notice, each with the contact from `contactSource`.
- [ ] `requestRegister` has exactly one row per test request, with conventions statuses and a `fulfilled` or `refused` outcome.

## Evidence for audit

- `correctionFieldRules` with route, reviewers and source owner per field.
- A sample history record (values redacted) and its audit event.
- Sample receipt and outcome notices showing the contact.
- Test results for ownership, separation, two reviewers, staff-assisted requests and propagation.
- `requestRegister` extract for corrections, with decline reasons.
