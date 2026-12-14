# Control 55: Email Domain Authentication (SPF, DKIM and DMARC on the domain that sends notices to users)

**DPDP:** Rules r.7(1); Act s.8(5). See `../reference/dpdp-law.md`
**Also:** RFC 7208 (SPF), RFC 6376 (DKIM), RFC 7489 (DMARC)
**Type:** Infra
**Applies when:** the product sends email to users (sign-up, OTP, consent, rights replies, breach notices)
**Bindings:** `mailDomain`, `notifier`, `iacRepo`, `alertSink`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 06 SSO and MFA, 20 Contact details, 30 Breach notice, 31 Rights and grievance desk

## Requirement

What the law asks: breach notices reach each affected person "through her user account or any mode of
communication registered by her" (r.7(1)); safeguards are reasonable (s.8(5)). Mail from an unauthenticated domain
goes to spam, and anyone can forge it, so after a breach attackers send fake "breach notices" that phish the same
users. The law names no mail standard; SPF, DKIM and DMARC are how a domain proves its mail is real.
What the control means in the app: every domain `notifier` sends from publishes SPF and DKIM and a DMARC policy that
rejects forged mail; DMARC reports are watched.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Sending domain** — options: the main domain / a dedicated subdomain (for example `notify.<domain>`). Default: a dedicated subdomain, so marketing tools on the main domain cannot weaken it.
- **D2 DMARC policy** — options: `none` / `quarantine` / `reject`. Default: start at `none` with reports, move to `reject` once reports show only legitimate senders (policy).
- **D3 Report handling** — options: own mailbox / a DMARC report service. Default: a report service, reviewed monthly.

## Rules

- `mailDomain` lists every domain `notifier` sends from, per D1. (RFC 7489)
- Each sending domain publishes an SPF record listing only its real senders and ending in `-all`. (RFC 7208)
- All mail is DKIM-signed with keys of at least 2048 bits, rotated at least yearly. (RFC 6376; policy)
- Each domain publishes DMARC with alignment, moving to the D2 target. (RFC 7489; policy)
- Domains that never send mail publish SPF `-all` and DMARC `reject`. (RFC 7489)
- DMARC reports are reviewed per D3; unknown senders are investigated through `findingTracker`. (policy)
- DNS records are managed in `iacRepo`; a change raises an alert through `alertSink`. (policy)

## Implementation steps

1. List sending services and domains in `mailDomain`.
2. Publish SPF and DKIM for each; check alignment with a test message.
3. Publish DMARC at `none` with reports; review for a month; move to `reject`.
4. Publish deny-all records on non-sending domains.
5. Move DNS records into `iacRepo`; add the change alert.

## Deliverable

```text
notify.example.com.         TXT  "v=spf1 include:<mail-provider-spf> -all"
s1._domainkey.notify.example.com. CNAME <provider DKIM target>
_dmarc.notify.example.com.  TXT  "v=DMARC1; p=reject; adkim=s; aspf=s; rua=mailto:<report address>"
parked.example.com.         TXT  "v=spf1 -all"
_dmarc.parked.example.com.  TXT  "v=DMARC1; p=reject"
```

## Verify

- [ ] `mailDomain` lists every sending domain and service.
- [ ] A DNS lookup shows SPF ending in `-all` for each sending domain.
- [ ] A test notice's headers show DKIM pass with a 2048-bit key and DMARC pass.
- [ ] DMARC on each sending domain is at the D2 target.
- [ ] Non-sending domains publish SPF `-all` and DMARC `reject`.
- [ ] The last monthly DMARC review is recorded and unknown senders have tickets.
- [ ] A DNS change outside `iacRepo` raises an alert.

## Evidence for audit

- The DNS records and a test message's authentication results.
- DMARC reports and review notes.
