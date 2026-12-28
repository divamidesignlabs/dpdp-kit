# Control 03: Allow Easy Consent Withdrawal (let a person take back a consent as easily as they gave it, and make the software and its processors stop)

**DPDP:** Act s.6(4)–(6), s.6(7), s.6(10), s.8(1), s.8(7); Rules r.3(c)(i), r.8(3).
**Also:** WCAG 2.2 AA for the withdrawal screen.
**Type:** Feature
**Applies when:** Any processing relies on consent (s.6)
**Bindings:** `consentStore`, `purposeRegister`, `recipientRegister`, `processorNotifier`, `notifier`, `identityVerifier`, `authorizationGuard`, `erasureQueue`, `auditRecorder`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 01 Privacy Notice, 02 Capture Consent, 04 Purpose Restriction, 13 CRUD Logs, 15 Log Retention, 17 Delete Pipeline, 27 Data Flows

## Requirement

What the law asks: the person may withdraw consent at any time, "with the ease of doing so being comparable to the ease with which such consent was given" (s.6(4)); the notice gives the link and other means to do so (r.3(c)(i), owned by 01). The person bears the consequences, and processing before the withdrawal stays lawful; orders already placed and paid for are still fulfilled (s.6(5) and its illustration). The fiduciary must, "within a reasonable time, cease and cause its Data Processors to cease processing", unless a law requires or allows it (s.6(6)); no number is set for "reasonable time". The data is then erased unless a law requires keeping it (s.8(7)), but r.8(3) keeps personal data, traffic data and logs for at least one year from processing, even after account deletion.
What the control means in the app: every consent has a withdraw control next to where it was given. A withdrawal appends a `withdrawn` row, stops every dependent flow at its next use, tells each processor and records its confirmation, and hands the data to 17, which applies the r.8(3) floor.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Time to stop** — options: at next use in the app plus N hours for processors / N days overall. Default: at next use for anything the app runs, and processor confirmation within a period `TBD — owner`, because s.6(6) sets no number and a live check costs nothing.
- **D2 How processors are told** — options: API call with acknowledgement / ticket / contract only. Default: API call or ticket through `processorNotifier` with a stored confirmation, because the fiduciary answers for processors (s.8(1)).
- **D3 Grain** — options: per purpose / per purpose and channel, plus "withdraw all optional". Default: the same grain as 02's D1 plus "withdraw all optional", because ease is judged against how consent was given.
- **D4 Confirmation** — options: on screen only / on screen plus a message. Default: both, stating what stopped and what continues, because it helps prove the effect.
- **D5 Withdrawal from a message** — options: none / a signed link that opens the withdrawal page / one-click. Default: a signed link to the page, because one-click links are triggered by mail scanners.
- **D6 Assisted channel** (phone, desk) — options: none / allowed with an identity check. Default: allowed with `identityVerifier` and the same effect, because some people cannot use the app.
- **D7 Withdrawal of a consent the service depends on** — options: disable the dependent features / close the account (see 17, 31). Default: disable the dependent features and show the consequence, because s.6(5) puts the consequence on the person but does not require closing the account.

## Rules

**Ease**
- Every consent MUST have a withdraw control in the same interface where it was given, and in the account's privacy settings. (s.6(4))
- Withdrawing MUST NOT take more steps or stronger authentication than giving, and MUST NOT ask for a reason. (s.6(4); policy)
- Each item MUST be withdrawable on its own at the grain in D3. (s.6(4))
- The withdraw route MUST NOT be removable by a feature flag or build setting while consents exist. (s.6(4))
- A withdraw link in a message MUST be signed, tied to the person and purpose, and expire. (policy)
- An assisted withdrawal MUST pass `identityVerifier`, record the actor, and have the same effect as the in-app route; no other staff role may withdraw or grant for a person (see 07). (policy)
- For a child or guarded adult, the parent or guardian on the consent row (`guardianSubjectId`) MUST be able to withdraw, recorded as the actor (see 32). (s.6(4), s.9(1))
- Withdrawals from a registered Consent Manager MUST be accepted as in 02 D7. (see 02)

**Record**
- A withdrawal MUST append a `withdrawn` row in `consentStore` with the fields in 02; earlier rows stay unchanged. (s.6(10))
- Withdrawing a consent that is not currently `granted` MUST be refused without writing. (policy)
- The person MUST be able to see their history of grants, denials and withdrawals. (policy)

**Effect**
- Every dependent flow, including queued, scheduled and retried jobs, MUST check the state in `consentStore` at the moment of use, never a cache or copy that can lag. (s.6(6))
- Processing in the app MUST stop at its next use, and processors MUST confirm within the D1 period. (s.6(6))
- Each processor in `recipientRegister` for the purpose MUST be told through `processorNotifier`, and its confirmation stored. (s.6(6), s.8(1))
- A failed or unconfirmed processor notice MUST raise an alert, be retried, and stay open until confirmed. (s.6(6))
- Processing that continues because a law requires or allows it MUST be listed with its basis and shown to the person. (s.6(6))
- Orders, payments and services already contracted before the withdrawal MUST be completed, and earlier processing MUST NOT be undone. (s.6(5))
- The consequence of withdrawing MUST be shown in neutral words before the person confirms, and withdrawal MUST NOT disable anything that does not depend on that consent. (s.6(5); policy)
- The person MUST receive the confirmation chosen in D4. (policy)
- Data from the withdrawn purpose MUST NOT be reused for another purpose without its own ground (see 04). (s.6(1))

**Erasure hand-over**
- A withdrawal MUST put the data classes used only by that purpose (`purposeRegister.classesOnlyFor`) into `erasureQueue`; 17 erases it once the r.8(3) one-year minimum and any legal hold end. (s.8(7), r.8(3))
- Until then the data MUST be restricted to the r.8(3) purposes. (r.8(3))
- The consent rows themselves MUST be kept as proof (see 02 D3). (s.6(10))
- Each withdrawal and each processor notice MUST be written to `auditRecorder`, with no personal data (retention: see 15). (r.6(1)(c))

## Implementation steps

1. Inspect the project and report: every consent and where it is given; every flow, job and processor that depends on each; whether jobs re-check consent at use; how processors are contacted; current withdraw routes and their step counts. Resolve bindings and ask D1–D7.
2. Build the inventory from `purposeRegister`: consent → dependent flows → processors (from `recipientRegister`) → continuing legal basis.
3. Add the withdraw control beside each grant and in privacy settings, with the D7 consequence text and history.
4. Build the withdraw endpoint: identity from the session, `authorizationGuard`, append to `consentStore`, enqueue propagation in the same transaction.
5. Make every dependent flow and job call `consentStore.hasConsent(subjectId, purposeId, channel?)` (02) at use.
6. Build propagation: `processorNotifier` per processor, store confirmations, alert through `alertSink`, retry; then `erasureQueue` hand-over and `notifier` confirmation.
7. Add D5 signed links and the D6 assisted route with `identityVerifier`.
8. Turn each Verify line into a test; report each Rule as Met / Partly met / Not met with proof.

## Correct pattern

```typescript
// Illustrative TypeScript: adapt to the host stack using the bindings.
// requestId: passed when the withdrawal came through the rights desk (31), which opened the row.
async function withdraw(session: Session, purposeId: string, channel: string, requestId?: string) {
  const subjectId = session.subjectId;
  await authorizationGuard.require(session.actorId, "consent:write", subjectId);
  const current = await consentStore.latest(subjectId, purposeId, channel);
  if (current?.state !== "granted") throw new Error("nothing to withdraw");
  await consentStore.append({ ...current, state: "withdrawn", source: "direct", proxy: session.proxy,
    actorId: session.actorId, actorType: session.actorType, at: clockSource.now() });
  await auditRecorder.write({ eventType: "consent.withdraw", actorId: session.actorId,
    actorType: session.actorType, subjectId, purposeId, requestId, outcome: "success" });
  await propagate(subjectId, purposeId, requestId);                // queued job in production, retried on failure
}

async function propagate(subjectId: string, purposeId: string, requestId?: string) {
  for (const p of recipientRegister.list({ role: "processor", purposeIds: purposeId })) {
    const receipt = await processorNotifier.stop(p.id, subjectId, purposeId);
    if (!receipt.confirmed) await alertSink.raise("processor-stop-unconfirmed", { processor: p.id });
  }
  await erasureQueue.request({ subjectId, classIds: await purposeRegister.classesOnlyFor(subjectId, purposeId),
    trigger: "withdrawal", requestId });              // 17 applies holds and r.8(3)
  await notifier.send(subjectId, "consent-withdrawn-confirmation", { purposeId });
}
```

## Bad pattern

```typescript
// BAD: one flag flipped; queued jobs, partners and exports never see it.
user.marketingOptIn = false;
for (const m of batchPreparedYesterday) mailer.send(m);   // BAD: no consent check at send time
// BAD: withdrawal deletes everything at once, ignoring r.8(3) and the paid order still in delivery.
await db.delete("users", { id: subjectId });
```

## Verify

- [ ] For each consent, a withdraw control exists next to the grant and in privacy settings.
- [ ] Count actions: withdrawing takes no more than granting; no reason field, no extra password prompt.
- [ ] Withdrawing one item leaves the others `granted`.
- [ ] With every feature flag off, the withdraw route still returns 200.
- [ ] A tampered or expired withdraw link returns 403 and changes nothing.
- [ ] An assisted withdrawal without identity check is refused; with it, the row records the staff actor; a support or HR role outside D6 gets 403.
- [ ] The guardian on a test child's consent row can withdraw it; the row records the guardian as actor; another adult cannot.
- [ ] A Consent Manager withdrawal creates a `withdrawn` row with the manager as source.
- [ ] After withdrawal a new `withdrawn` row exists and the `granted` row is unchanged.
- [ ] Withdrawing a non-granted item returns 409 and writes nothing; the history view lists grant and withdrawal.
- [ ] A job queued before the withdrawal does not send when it runs after it, even with a warm consent cache.
- [ ] Each processor for the purpose has a stored stop confirmation within the D1 period.
- [ ] Make a processor endpoint fail: an alert fires, retries run, the item shows open.
- [ ] The confirmation lists any processing that continues and its legal basis.
- [ ] A paid order placed before withdrawal is still delivered.
- [ ] The consequence text appears before the confirm button, and the D4 confirmation arrives; features not tied to the consent still work.
- [ ] A flow of another purpose is refused access to data collected only for the withdrawn purpose.
- [ ] An `erasureQueue` entry exists; the data is not erased before one year from its last processing, and meanwhile normal app roles get 404 on it.
- [ ] The consent rows remain after erasure of the purpose data.
- [ ] Audit events exist for the withdrawal and each processor notice, with no names or emails.

## Evidence for audit

- The consent → flow → processor inventory with the continuing legal bases; answers to D1–D7.
- Recording of grant and withdrawal for one consent, with step counts.
- Sample `consentStore` rows (granted then withdrawn) and audit events.
- Processor stop notices with confirmations, and one failed-then-retried example with its alert.
- The `erasureQueue` entry for a test withdrawal and 17's scheduled erase date.
- Test output for every Verify item.
