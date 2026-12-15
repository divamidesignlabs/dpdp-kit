# Control 45: SSO and MFA for Cloud Access (every person signs in to the cloud through SSO with MFA; no root use)

**DPDP:** Rules r.6(1)(b); Act s.8(5). See `../reference/dpdp-law.md`
**Also:** CIS cloud foundations benchmarks; NIST SP 800-63B
**Type:** Infra
**Applies when:** the product runs on cloud infrastructure the team or the client controls
**Bindings:** `cloudAccounts`, `identityProvider`, `iacRepo`, `alertSink`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 06 SSO and MFA, 08 Unique IDs, 46 No SSH or RDP, 47 Cloud IAM, 48 Cloud audit trail

## Requirement

What the law asks: control of access to the computer resources that hold personal data (r.6(1)(b)). Cloud console
and CLI access reaches every store at once, so it needs the strongest sign-in. Application sign-in is 06; database
sign-in is DB-05.
What the control means in the app: people reach the cloud only through the organisation's identity provider, with a
phishing-resistant second factor, short sessions and named identities. The root or owner account is locked away.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Identity provider** — options: the organisation's IdP federated to the cloud / the cloud's own user directory. Default: the organisation's IdP, so leavers lose access in one place.
- **D2 Second factor** — options: passkey or security key / authenticator app. Default: passkey or security key for anyone with production access, because they resist phishing (NIST).
- **D3 Session length** — options: 1 hour / 8 hours. Default: 1 hour for production roles, 8 hours for read-only (policy).
- **D4 Conditional access** — options: none / managed device or known network required. Default: managed device required for production roles (policy).

## Rules

- Every person reaches the cloud console and CLI through `identityProvider` with a personal identity; no shared human users. (r.6(1)(b); see 08)
- MFA is required for every human sign-in; production roles use the D2 factor. (r.6(1)(b); NIST)
- CLI access uses short-lived credentials from SSO, not stored access keys. (r.6(1)(b); policy)
- Sessions last no longer than D3. (policy)
- Conditional access per D4 applies to production roles. (policy)
- The root or owner account has MFA on a hardware key, no access keys, and is used only for tasks that need it, with an alert on every use. (CIS)
- Break-glass accounts are named, MFA-protected, stored sealed, and alert on use. (policy)
- Leaving the organisation removes cloud access through the IdP the same day. (r.6(1)(b); policy)

## Implementation steps

1. Federate `identityProvider` to every account in `cloudAccounts`; map IdP groups to cloud roles in `iacRepo`.
2. Remove local human users; move CLI use to SSO short-lived credentials.
3. Enforce MFA and D2 factors in the IdP; set session lengths.
4. Secure the root account; delete its keys; add the root-use alert to `alertSink`.
5. Create and seal break-glass accounts; test them once a year; track gaps in `findingTracker`.

## Deliverable

```markdown
# Cloud access register
| Account | Role | IdP group | MFA factor | Session | Conditional access |
|---|---|---|---|---|---|
| prod | admin | cloud-prod-admin | security key | 1 h | managed device |
| prod | read-only | cloud-prod-read | authenticator | 8 h | none |
Root account: MFA <key serial>, keys: none, last use: <date>  ·  Break-glass: <names>, last test: <date>
```

## Verify

- [ ] The cloud user list shows no local human users; all people come through the IdP.
- [ ] Sign-in without MFA is refused; production roles accept only the D2 factor.
- [ ] No human has long-lived access keys.
- [ ] A production session expires after the D3 length.
- [ ] Sign-in to a production role from an unmanaged device is refused.
- [ ] The root account has MFA, no keys, and a test sign-in raised an alert.
- [ ] Break-glass accounts were tested within 12 months and alert on use.
- [ ] A test leaver loses cloud access on the day the IdP account is disabled.

## Evidence for audit

- The cloud access register and the IdP policy settings.
- The root-account report and the last break-glass test.
