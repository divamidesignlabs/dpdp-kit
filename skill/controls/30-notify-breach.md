# Control 30: Notify Users of a Breach (tell each affected person what happened, what it means for them and what to do)

**DPDP:** Act s.8(6); Rules r.7(1)(a)–(e), r.7(2)(b)(vi), r.23(2). See `../reference/dpdp-law.md`
**Also:** CERT-In Directions 2022 (6-hour incident report to CERT-In, a separate duty)
**Type:** Feature
**Applies when:** Always
**Bindings:** `dataInventory`, `auditLogReader`, `subjectProfile`, `disclosureLog`, `incidentRegister`, `breachTemplates`, `notifier`, `contactSource`, `auditRecorder`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 13 Audit logs, 16 SIEM and alerts, 20 Contact details, 27 Data-flow map, 31 Rights and grievance desk, 32 Children, 36 Incident response

## Requirement

What the law asks: on becoming aware of a breach, tell "each affected Data Principal, in a concise, clear and plain
manner and without delay, through her user account or any mode of communication registered by her" (r.7(1)): (a)
what happened, its nature, extent and timing; (b) the likely consequences for her; (c) the mitigation done and under
way; (d) the safety steps she can take; (e) a business contact who can answer her questions. The Board report within
72 hours (r.7(2)) is an organisational process, but it must include "a report regarding the intimations given to
affected Data Principals" (r.7(2)(b)(vi)). Failing to notify carries a penalty of up to ₹200 crore (Schedule item 2).
The CERT-In 6-hour report is separate law and this control does not satisfy it.
What the control means in the app: from an incident's scope the team gets the list of affected people in minutes,
sends an approved, pre-written notice to each through the app inbox and a registered channel, and can export a
per-person delivery report for the Board.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Who approves sending** — options: incident owner / DPO / both. Default: the DPO or a named deputy, because one approver avoids delay and the DPO answers the r.7(1)(e) queries.
- **D2 Channels** — options: in-app only / in-app plus primary registered channel / in-app plus every registered channel. Default: in-app plus the primary registered channel (email, else SMS), because r.7(1) allows either and two routes cover people who no longer sign in.
- **D3 Uncertain scope** — options: notify only confirmed cases / notify everyone who cannot be ruled out. Default: everyone who cannot be ruled out, with the reason recorded, because r.7(1) asks for each affected person "to the best of its knowledge" and a dump or bulk read leaves no per-person trail; over-inclusion is preferred when unsure.
- **D4 Languages** — options: English only / every language the privacy notice offers. Default: every language the notice offers (see 01), because the person already chose one.
- **D5 Child and guarded-person records** — options: notify the account holder / also the parent or guardian. Default: the person in `subjectProfile.guardianSubjectId` (see 32), because they act for the child or guarded person.
- **D6 Follow-up notices** — options: one notice / updates when facts change. Default: updates linked to the same incident, because (a)–(c) often change after the first notice.
- **D7 Dry-run frequency** — options: yearly / twice a year. Default: yearly and after any change to the flow (policy).

## Rules

- The affected set starts from `dataInventory`: every subject with data in the scoped stores and data classes during the window. 13's events and `exportManifestId` only narrow it where they prove a subject was not reached; when unsure, keep the subject in (D3). The query and its parameters are saved on the incident. (r.7(1))
- Every affected person is notified without delay once the set is approved; sending does not wait for the Board report or the end of the investigation. (r.7(1))
- Each notice fills all five fields (a)–(e); a notice with an empty field cannot be sent. (r.7(1)(a)–(e))
- Field (e) comes from `contactSource`, never typed into the template (see 20). (r.7(1)(e))
- Notices go to the in-app inbox and to channels the person registered; never to a channel she did not register. (r.7(1))
- For a child or guarded person, the notice also goes to `subjectProfile.guardianSubjectId` per D5 (see 32). (policy)
- A notice never reveals a disclosure suppressed under r.23(2) (`disclosureLog.suppressed`). If the breach cannot be described without it, that person's notice is held for a legal decision (r.7(1) still applies), and the hold is recorded on the incident; `TBD — legal owner`. (r.23(2), r.7(1))
- The text is concise and plain and in the person's chosen language (see 01). (r.7(1))
- The notice contains no breached data values, no secrets and no link that asks for a password or OTP. (policy)
- Templates for the likely breach types are written and approved before any incident, and stored in `breachTemplates`. (policy)
- Sending needs a recorded approval by the D1 approver. (policy)
- Delivery status (queued, sent, delivered, failed) is recorded per person, failures are retried on another registered channel, and a delivery report can be exported for the Board. (r.7(2)(b)(vi))
- Each send is a `breach.notice.sent` audit event with the canonical fields and no message content. (see 13)
- The full flow is tested in a dry run against test accounts, at the D7 frequency. (policy)
- The incident runbook keeps the CERT-In 6-hour report as its own track (see 36). (CERT-In)

## Implementation steps

1. Add `incidentRegister`: incident id, scope (data classes, stores, window), affected-set query, approver, status.
2. Resolve scope to `subjectId`s from `dataInventory` stores and classes in the window; use `auditLogReader` (13's events, `exportManifestId`) only to narrow.
3. Write `breachTemplates` with the five fields as required slots, per language; get legal approval and store versions.
4. Build the send job: approval check, template render, `contactSource` contact, `notifier` to inbox and channel.
5. Record per-person delivery with `clockSource` times; write `auditRecorder` events; build the CSV report export.
6. Run a dry run on test accounts; record the result on a test incident.

## Correct pattern

```typescript
// Illustrative TypeScript: adapt to the host stack using the bindings.
declare function subjectsWithDataIn(stores: string[], classes: string[], from: Date, to: Date): Promise<string[]>;
async function notifyAffected(incidentId: string) {
  const inc = await incidentRegister.get(incidentId);
  if (!inc.approvedBy) throw new Error("approval required (D1)");
  const stores = [...new Set(inc.dataClasses.flatMap((c) => dataInventory.byClass(c).map((r) => r.store.name)))];   // 27
  const all = await subjectsWithDataIn(stores, inc.dataClasses, inc.windowStart, inc.windowEnd);
  const ruledOut = await auditLogReader.provenNotReached(inc);   // narrows only; empty if unsure (D3)
  const contact = await contactSource.current();
  for (const subjectId of all.filter((id) => !ruledOut.has(id))) {
    const rows = await disclosureLog.forSubject(subjectId);
    if (rows.some((d) => d.suppressed && inc.disclosureIds.includes(d.id))) {   // r.23(2): never reveal it
      await incidentRegister.holdForLegal(incidentId, subjectId); continue;      // held, not dropped (r.7(1))
    }
    const data = { description: inc.description, consequences: inc.consequences, mitigation: inc.mitigation,
      safetySteps: inc.safetySteps, contact };
    breachTemplates.assertComplete(inc.templateId, data);        // throws if any of (a)–(e) is empty
    const { guardianSubjectId } = await subjectProfile.get(subjectId);
    for (const to of guardianSubjectId ? [subjectId, guardianSubjectId] : [subjectId]) {  // D5
      const result = await notifier.send(to, inc.templateId, data, { channels: ["inbox", "primary"] }); // language: 01
      await incidentRegister.recordDelivery(incidentId, to, result.status, clockSource.now());
      await auditRecorder.write({ eventType: "breach.notice.sent", actorId: inc.sendJobId, actorType: "service",
        subjectId, resourceType: "incident", resourceId: incidentId, outcome: result.ok ? "success" : "failure" });
    }
  }
}
```

## Bad pattern

```typescript
// BAD: one generic blog post instead of a notice to each affected person, written during the incident
await cms.publish("security-update", draftedTonight);
// BAD: mailing a bought or scraped list, with the leaked fields pasted in
await mailer.send(allEmails, `Your data (${leakedRow.pan}) may be exposed. Log in here: ${link}`);
```

## Verify

- [ ] A test incident scope returns every subject with data in the scoped stores and classes (including ones with no 13 events), and the saved query reruns to the same set.
- [ ] A test child's notice also reaches the `guardianSubjectId` account.
- [ ] A subject with a `suppressed` disclosure tied to the incident gets no automatic notice; a legal hold for that person is on the incident and no sent notice mentions the disclosure.
- [ ] Sending without an approval fails; with one it succeeds and records who approved.
- [ ] Rendering a template with any of (a)–(e) empty throws; a rendered sample shows all five fields.
- [ ] The contact in a sample notice equals the current `contactSource` value; change it and re-render.
- [ ] Each test person gets an inbox message and a message on a registered channel only.
- [ ] A sample notice in each D4 language is reviewed for plain language.
- [ ] grep of rendered notices finds no breached field values and no password or OTP prompt.
- [ ] Approved templates exist in `breachTemplates` with version and approval date.
- [ ] A forced channel failure retries on another channel; the exported report lists every person with a status.
- [ ] Audit events exist per send with canonical fields and no message body.
- [ ] The last dry-run record is within the D7 period.
- [ ] The incident runbook names the CERT-In report track and its owner.

## Evidence for audit

- The approved template set with versions, and the last dry-run record.
- For a real or test incident: the scope, the affected-set query, the approval and the delivery report.
- Sample rendered notices (inbox and channel) in each language.
