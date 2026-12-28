# Control 04: Enforce Purpose Restriction (use personal data only for a registered purpose on a recorded ground, and make the server refuse anything else)

**DPDP:** Act s.2(za), s.4, s.6(1), s.7, s.8(2), s.8(7), s.8(8); Rules r.6(1)(c), r.8(1) and Third Schedule.
**Also:** OWASP ASVS 5.0 V2 (business logic) and V8 (authorisation).
**Type:** Feature
**Applies when:** Always
**Bindings:** `purposeRegister`, `flowPurposeMap`, `purposeCheck`, `consentStore`, `objectionRegister`, `subjectProfile`, `disclosureLog`, `recipientRegister`, `processorNotifier`, `authorizationGuard`, `erasureQueue`, `auditRecorder`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 01 Privacy Notice, 02 Capture Consent, 03 Consent Withdrawal, 05 Remove Unnecessary Fields, 07 Role-Based Access, 13 CRUD Logs, 17 Delete Pipeline, 27 Data Flows, 32 Children's Data

## Requirement

What the law asks: personal data may be processed only for a lawful purpose, on consent or for a legitimate use (s.4). The "specified purpose" is the one in the notice (s.2(za)), and consent is limited to it (s.6(1)). Legitimate uses are listed in s.7; under s.7(a) data the person "voluntarily provided" may be used for that purpose until she indicates she does not consent, and then processing stops (Illustration II). Processors act only under a valid contract (s.8(2)). Data is erased when the purpose is no longer served unless a law requires keeping it (s.8(7)). A fixed "deemed ended" period exists only for the Third Schedule classes: e-commerce entities with at least 2 crore users in India, online gaming intermediaries with at least 50 lakh, and social media intermediaries with at least 2 crore (s.8(8), r.8(1)).
What the control means in the app: a purpose register, read by code, records each purpose with its data, ground and recipients. Every flow that touches personal data declares its purpose, and one server-side check refuses a use whose purpose, ground, role or recipient does not match. People can object to s.7(a) uses.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Grain of a purpose** — options: broad ("account administration") / per service (sign-up, orders, support, marketing) / per flow. Default: per service, with data uses listed under each, because broad purposes cannot be enforced and per-flow ones are costly to keep current.
- **D2 Ground per purpose** — options: consent (s.6) / a named s.7 clause (for example s.7(a) or s.7(i) employment). There is no general "legal obligation" or "legitimate interest" ground; s.7(d) covers only disclosure to the State. Default: none; each ground is `TBD — owner` (legal), because choosing a ground is a legal judgement.
- **D3 When the check cannot decide** — options: fail closed everywhere / fail closed for consent-based and outbound uses, open with an alert for core service flows. Default: the second, because outage cost differs by flow.
- **D4 Unclassified flow** — options: block / allow and alert. Default: block, because deny by default is the safer pattern (OWASP).
- **D5 Analytics, AI and model training** — options: not allowed / de-identified data only / its own purpose and ground. Default: its own registered purpose and ground, with the provider in `recipientRegister`, because it is a new use and often a new processor.
- **D6 Reason for staff reports and reveals** — options: none / a purpose chosen from the register and checked against the role. Default: a purpose from the register, because free text cannot be checked.
- **D7 Objection to s.7(a)** — options: per purpose / one "stop using my data" switch. Default: per purpose, shown in the same privacy settings as consents, because s.7(a) is purpose-specific.

## Rules

**Register**
- Each purpose MUST be in `purposeRegister` with id, plain description, `ground` (consent or an s.7 clause), `kind`, data classes, allowed recipients, `exemption` (a Fourth Schedule item if claimed, see 32) and owner. (s.4)
- The ground MUST be the one recorded under D2; code MUST NOT assume a ground. (s.4)
- The same purpose id MUST be used in the notice (01), consent items (02) and `flowPurposeMap`. (s.2(za))
- A new use of existing data MUST be added to the register and reviewed before release. (s.6(1))

**Check at use**
- Every flow that reads, sends, exports or shares personal data MUST declare one purpose in `flowPurposeMap`. (s.4)
- `purposeCheck` MUST run on the server before the use and compare the flow's purpose with the data classes, the ground and the actor's role. (s.4)
- A consent-based purpose MUST require a current grant from `consentStore.hasConsent(subjectId, purposeId, channel?)` (02); an s.7(a) purpose MUST require no objection on record. (s.6(1), s.7(a))
- An unclassified flow MUST follow D4. (OWASP ASVS 5.0 V2)
- If the register or consent data cannot be read, the flow MUST follow D3 and raise an alert. (policy)
- Data MUST go only to recipients allowed by the purpose and listed in `recipientRegister`, with a contract reference (see 27). (s.8(2))
- Each disclosure to a recipient MUST write a `disclosureLog.record(row)` at sharing time, with `lawfulRequest` and `suppressed` set (19 reads it). (s.11(1)(b), s.11(2), r.23(2))
- Personal data MUST NOT be sent to an analytics or AI service unless D5 registered it. (s.4)
- Staff reports, exports and reveals MUST be tied to a purpose permitted for the role, as decided in D6 (see 07). (s.4)
- For a person with `subjectProfile.isChild`, a purpose of `kind` tracking, profiling or advertising MUST be refused unless its `exemption` records a Fourth Schedule item (see 32). (s.9(3), r.12)

**Legitimate use (s.7)**
- The person MUST be able to object to each s.7(a) purpose; doing so MUST be as easy as withdrawing a consent. (s.7(a); policy)
- Each objection MUST be audited as `objection.received`; the purpose MUST then stop at next use and processors MUST be told through `processorNotifier`, as in 03. (s.7(a))
- Uses under s.7(b)–(i) MUST name the clause and the law, order or duty that supports them; s.7(d) MUST be used only for a disclosure to the State. (s.7)

**End of purpose**
- When a purpose is served or objected to, its `purposeRegister.classesOnlyFor(subjectId, purposeId)` MUST be sent to `erasureQueue`; 17 applies the r.8(3) one-year floor. (s.8(7))
- Inactivity erasure with the 48-hour warning MUST be built only by Third Schedule entities (see 17); others set their own end-of-purpose rule, `TBD — owner`. (r.8(1))

**Logging**
- Every refusal MUST be written to `auditRecorder` as `purpose.denied` with `outcome: denied`, `actorType`, `actorId`, `purposeId`, `resourceType`, `at`, and no personal data. (r.6(1)(c))
- Each change to the register or to `flowPurposeMap` MUST be audited. (r.6(1)(c))

## Implementation steps

1. Inspect the project and report: every store of personal data, every flow that reads, sends, exports or shares it (jobs, messages, reports, partner payloads, AI or analytics calls), the roles that reach it, and any existing purpose list. Resolve bindings and ask D1–D7.
2. Write `purposeRegister` (D1, D2), each entry signed off by its owner.
3. Build `flowPurposeMap` from the flow inventory; add a CI check that fails when a new route or job lacks an entry (D4).
4. Build `purposeCheck` in the server layer: `authorizationGuard` for the role, `consentStore.hasConsent()` or `objectionRegister` for the ground, `subjectProfile` for the child limit, `recipientRegister` for outbound targets, and `disclosureLog` for each disclosure.
5. Put the check in front of every flow from step 1, including generic send routes and reports (D6).
6. Build the objection route (D7): append to `objectionRegister`, write `objection.received` to `auditRecorder`, stop at use, `processorNotifier`, then `erasureQueue.request({ subjectId, classIds, trigger: "objection", requestId })`.
7. Send refusals and register changes to `auditRecorder`; alerts for check failures to `alertSink`.
8. Turn each Verify line into a test; report each Rule as Met / Partly met / Not met with proof.

## Correct pattern

```typescript
// Illustrative TypeScript: adapt to the host stack using the bindings.
async function checkPurpose(flowId: string, subjectId: string, actor: Actor, recipientId?: string) {
  const flow = await flowPurposeMap.get(flowId);
  const purpose = flow ? await purposeRegister.get(flow.purposeId) : undefined;
  const no = async (reason: string) => {
    await auditRecorder.write({ eventType: "purpose.denied", outcome: "denied", actorId: actor.id,
      actorType: actor.type, subjectId, purposeId: purpose?.id, resourceType: "flow", resourceId: flowId });
    throw new Error(`refused: ${reason}`);
  };
  if (!flow || !purpose) return no("unclassified-flow");             // D4
  if (!(await authorizationGuard.allows(actor.id, `purpose:${purpose.id}`))) return no("role");
  if (purpose.ground === "consent" && !(await consentStore.hasConsent(subjectId, purpose.id, flow.channel)))
    return no("no-consent");
  if (purpose.ground === "s.7(a)" && (await objectionRegister.has(subjectId, purpose.id))) return no("objected");
  const profile = await subjectProfile.get(subjectId);              // s.9(3): see 32
  if (profile.isChild && ["tracking", "profiling", "advertising"].includes(purpose.kind) && !purpose.exemption)
    return no("child");
  if (recipientId) {
    if (!purpose.recipients.includes(recipientId) || !(await recipientRegister.allowed(recipientId, purpose.id)))
      return no("recipient");
    await disclosureLog.record({ subjectId, recipientId, purposeId: purpose.id, classIds: purpose.dataClasses,
      at: clockSource.now(), lawfulRequest: false, suppressed: false });
  }
}
// Callers wrap this: a refusal stays a refusal; a lookup failure follows D3 and raises `alertSink`.
```

## Bad pattern

```typescript
// BAD: a generic send route with no purpose, no ground check and any recipient.
app.post("/send", (req) => mailer.send(req.body.to, req.body.subject, req.body.body));
// BAD: the whole record goes to an AI service that is in no register.
await llm.summarise(JSON.stringify(customer));
```

## Verify

- [ ] Every register entry has description, ground, kind, data classes, recipients, exemption (or none) and owner; each ground matches the signed D2 record.
- [ ] Grep notice, consent items and `flowPurposeMap` for purpose ids: one set of identical strings.
- [ ] A test branch adding a new route without a register review fails CI.
- [ ] Every route and job that touches personal data appears in `flowPurposeMap`; a missing one is refused (D4).
- [ ] A flow reading a data class outside its purpose is refused and logged.
- [ ] A consent-based flow for a person with no grant is refused; with a grant it runs.
- [ ] An s.7(a) flow for a person who objected is refused.
- [ ] With the register store down, a consent-based flow is refused and an alert fires.
- [ ] A payload to a recipient not allowed for the purpose is refused; an allowed one writes a `disclosureLog` row.
- [ ] A call to an unregistered AI or analytics endpoint is refused.
- [ ] A role without the purpose gets 403 on a report or export of it.
- [ ] For a child profile, a tracking, profiling or advertising purpose is refused unless it records an exemption.
- [ ] The objection control exists per s.7(a) purpose, with no more steps than a consent withdrawal.
- [ ] After an objection, an `objection.received` event exists, the next run of the flow is refused and the processor has a stop confirmation.
- [ ] Each s.7(b)–(i) purpose names its clause and supporting law.
- [ ] A served or objected purpose creates an `erasureQueue` entry with the `classesOnlyFor` classes.
- [ ] An inactivity erasure job exists only if the recorded class decision says the entity is in the Third Schedule.
- [ ] Refusal log lines have the canonical fields and no names, emails or field values.
- [ ] A register or map change creates an audit event.

## Evidence for audit

- `purposeRegister` with grounds, owners and change history; answers to D1–D7.
- `flowPurposeMap` exported from code and the CI check run.
- Test output for allowed and refused cases per purpose, including objection and recipient tests.
- Sample refusal and register-change audit events; a sample objection with the processor confirmation and `erasureQueue` entry.
- The recorded decision on whether the entity is a Third Schedule class.
