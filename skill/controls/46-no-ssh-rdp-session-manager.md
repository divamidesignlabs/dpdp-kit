# Control 46: No Inbound SSH or RDP (reach servers through a logged session manager instead)

**DPDP:** Rules r.6(1)(b), r.6(1)(c); Act s.8(5). See `../reference/dpdp-law.md`
**Also:** CIS cloud foundations benchmarks
**Type:** Infra
**Applies when:** the product runs on virtual machines, containers or nodes the team or the client manages
**Bindings:** `iacRepo`, `cloudAccounts`, `sessionManager`, `identityProvider`, `alertSink`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 15 Log retention, 43 Network segmentation, 45 SSO and MFA for cloud, 47 Cloud IAM

## Requirement

What the law asks: control of access to computer resources (r.6(1)(b)) and "visibility on the accessing of such
personal data, through appropriate logs, monitoring and review" (r.6(1)(c)). Open SSH or RDP ports are a top
attack path, and shell sessions are where bulk data access goes unrecorded.
What the control means in the app: no server accepts SSH or RDP from the internet. People reach servers through a
session manager that checks their identity and MFA and records the session.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Access path** — options: cloud session manager / bastion with SSO and recording. Default: the cloud session manager, because it needs no open port.
- **D2 Session recording** — options: commands only / full transcript. Default: full transcript, stored with log retention (see 15).
- **D3 Production shell access** — options: on request with approval / standing for on-call. Default: on request, time-limited, approved by a second person (policy).

## Rules

- No security group or firewall allows inbound 22 or 3389 from the internet. (CIS)
- Server access goes through `sessionManager`, which requires an `identityProvider` sign-in with MFA (see 45). (r.6(1)(b); policy)
- Every session is recorded per D2 and kept per 15. (r.6(1)(c); see 15)
- Production shell access is granted per D3 and expires on its own. (r.6(1)(b); policy)
- Password login is disabled on every host; no shared or static SSH keys for people. (r.6(1)(b); see 54)
- Each production session start sends an event through `alertSink` to the on-call channel. (r.6(1)(c); policy)
- Open-port findings go to `findingTracker` and are closed within a week. (policy)

## Implementation steps

1. Install the session manager agent through the base image in every account in `cloudAccounts`; give hosts the role it needs through `iacRepo`.
2. Turn on session logging to the log store; check that transcripts arrive.
3. Remove inbound 22 and 3389 rules; remove bastion public addresses.
4. Set up the D3 approval flow; remove standing production shell rights.
5. Add a scan for open SSH and RDP ports and the session-start alert.

## Deliverable

```hcl
resource "aws_ssm_document" "session_prefs" {
  name            = "SSM-SessionManagerRunShell"
  document_type   = "Session"
  document_format = "JSON"
  content = jsonencode({
    schemaVersion = "1.0"
    sessionType   = "Standard_Stream"
    inputs = {
      cloudWatchLogGroupName      = "/ssm/sessions"
      cloudWatchEncryptionEnabled = true
      idleSessionTimeout          = "20"
    }
  })
}
```

## Verify

- [ ] A scan of security groups and firewalls finds no inbound 22 or 3389 from the internet.
- [ ] A session start requires an IdP sign-in with MFA.
- [ ] A test session's transcript appears in the log store and is kept per 15.
- [ ] Production shell access without approval is refused; approved access expires.
- [ ] Password SSH login fails on a sample host; no person-held static keys exist.
- [ ] A production session start reaches the on-call channel.

## Evidence for audit

- The open-port scan report and the session-manager settings.
- A sample session transcript and an access approval record.
