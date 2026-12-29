# Control 29: Add CAPTCHA (bot challenge, verified on the server)

**DPDP:** Act s.8(5); Rules r.6(1)(b), r.6(1)(g). The law does not name CAPTCHA; this control is one way to meet the duty.
**Also:** OWASP Automated Threats (OAT-007 credential cracking, OAT-008 credential stuffing); OWASP ASVS 5.0 V6; WCAG 2.2 SC 3.3.8
**Type:** Feature (frontend + backend)
**Applies when:** The product has password sign-in, OTP sending, self sign-up, password reset or a public form. SSO-only products can mark it N/A.
**Bindings:** `captchaVerifier`, `captchaPolicy`, `captchaWidget`, `rateLimiter`, `secretStore`, `eventLogger`, `alertSink`, `recipientRegister`
**Related controls:** 01 Privacy notice, 12 Rate limits, 14 Failed attempts, 26 Secrets, 27 Data-flow map, 31 Rights and grievance desk

## Requirement

What the law asks: "reasonable security safeguards to prevent personal data breach" (s.8(5)), including access
control to computer resources (r.6(1)(b)) and effective technical measures (r.6(1)(g)).
What the control means in the app: bots cannot cheaply brute-force sign-in, spam OTPs, mass-register or flood public
forms. Where 12 says a challenge is due, the server verifies a CAPTCHA token with the provider. The provider receives
users' IP and device signals, so it is a recipient listed in `recipientRegister` (see 27). Which endpoints need
CAPTCHA, when it triggers, what happens when the provider is down and the reply shape are owned by 12; this control
owns only the provider, the widget and server verification.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Provider** — options: Cloudflare Turnstile / hCaptcha / reCAPTCHA / self-hosted (for example a proof-of-work challenge). Default: Turnstile or hCaptcha, because they collect less for advertising; self-hosted if users' networks block third parties or the transfer check in 27 fails.
- **D2 Per-tenant opt-out** — Default: none; an opt-out needs a written business reason and stays server-side.

## Rules

- Every protected request is verified on the server; the widget alone protects nothing. (OWASP)
- `captchaVerifier` calls the provider's verify API with the secret key and checks `success` and `hostname`, plus `action` and the score threshold where the provider returns them. (OWASP)
- A missing, expired or reused token (`timeout-or-duplicate`) is rejected. (OWASP)
- On provider error (unreachable, timeout, bad response), `captchaVerifier.verify` throws an error with status 503, `eventLogger` records it and `alertSink` is alerted; it returns false only for a failed check. A provider error is never a pass. Whether the request is refused or goes on in degraded mode is decided by 12 (D7). (see 12)
- Whether a request needs CAPTCHA is decided by `captchaPolicy` on the server, never by a client flag, header or body field. (OWASP)
- Endpoints, triggers, degraded mode and the "CAPTCHA required" reply come from 12; this control sets no numbers of its own. (see 12)
- CAPTCHA never replaces rate limits or lockout. (see 12)
- The secret key lives in `secretStore`; only the site key reaches the frontend. (see 26)
- Any kill switch is environment-level, audited, and off in production. (policy)
- Failure messages are generic and identical for existing and unknown accounts. (see 12)
- The challenge has an accessible path (invisible or managed mode, or audio), and no cognitive puzzle is the only option. (WCAG 2.2)
- The provider is in `recipientRegister` with its country and contract; whether the notice names it follows 01 D3 (see 01). (see 27)

## Implementation steps

1. Take the in-scope endpoints and triggers from 12; note how requests reach the server.
2. Settle D1–D2; put provider keys in `secretStore`; add the provider to `recipientRegister` (see 27).
3. Implement `captchaVerifier.verify(token, action)` once; apply it through `captchaPolicy` to every in-scope endpoint.
4. Log and alert provider errors with `eventLogger` and `alertSink`; wire 12's outage choice with `rateLimiter`.
5. Add `captchaWidget` to the matching forms; send the token; reset the widget after each attempt.
6. Write the tests under Verify.

## Correct pattern

```typescript
// Illustrative TypeScript: adapt to the host stack using the bindings.
// captchaVerifier.verify: the signature control 12 calls. true only on a real pass; false on a failed check;
// throws (status 503) when the provider cannot be reached, so 12 can tell an outage from a failed check (12 D7).
async function verify(token: string | undefined, action: string, ip?: string): Promise<boolean> {
  if (!token) return false;
  try {
    const secret = await secretStore.read("captcha-secret");
    const body = new URLSearchParams({ secret, response: token, ...(ip ? { remoteip: ip } : {}) });
    const res = await fetch(PROVIDER_VERIFY_URL, { method: "POST", body, signal: AbortSignal.timeout(3000) });
    const r = await res.json();
    return r.success === true && r.hostname === EXPECTED_HOST
      && (!PROVIDER_RETURNS_ACTION || r.action === action)          // Turnstile, reCAPTCHA v3
      && (r.score === undefined || r.score >= MIN_SCORE);            // score-based providers
    // success is false for a reused or expired token (error code timeout-or-duplicate)
  } catch {
    eventLogger.warn("captcha provider error", { failureCategory: "captcha_provider_error" }); // not an audit event
    alertSink.raise("captcha provider unreachable");
    throw Object.assign(new Error("captcha provider unreachable"), { status: 503 });   // never a pass; outage mode: see 12
  }
}

// guard for endpoints 12 marks always-on; sign-in uses 12's trigger. failure = the endpoint's normal failure reply
async function captchaGate(req: PublicRequest, action: string, failure: HttpResult): Promise<HttpResult | null> {
  if (!captchaPolicy.required(action)) return null;    // server-side policy, values from 12
  const ok = await captchaVerifier.verify(req.body.captchaToken, action, req.peer);
  return ok ? null : { status: failure.status, body: { ...failure.body, captchaRequired: true } };  // shape: see 12
}                                                      // rateLimiter (12) still runs after this gate
```

## Bad pattern

```typescript
if (req.headers["x-skip-captcha"] === "true") return next();   // BAD: client-controlled bypass
if (!req.body.captchaToken) return next();                     // BAD: missing token treated as pass
try { await verifyToken(t); } catch { return next(); }          // BAD: provider error fails open
```

## Verify

- [ ] Call each in-scope endpoint directly (curl) without a token → the endpoint's normal failure status with `captchaRequired: true` (12).
- [ ] Token minted for another hostname or action → rejected.
- [ ] Replay a token that already passed → rejected.
- [ ] Block the provider in a test: `verify` throws with status 503 (then 12's outage rule applies: refused, or degraded under 12 D7); a warning and an alert are recorded.
- [ ] Send `x-skip-captcha: true` or `captchaRequired: false` in the body → no effect.
- [ ] Grep the CAPTCHA code for numeric thresholds: none; it reads 12's values.
- [ ] With CAPTCHA disabled in a test, 12's limits still refuse excess attempts.
- [ ] Grep the frontend build for the secret key: no hit.
- [ ] Production config has the kill switch off; toggling it writes an audit event.
- [ ] CAPTCHA failure on an existing and an unknown account gives the same status and body.
- [ ] The challenge can be completed with keyboard and a screen reader.
- [ ] `recipientRegister` lists the provider with its country and contract; the notice matches 01 D3.

## Evidence for audit

- Endpoint list with CAPTCHA status (`captchaPolicy` export).
- Test run for the cases above; screenshots of the challenge on each form.
- The provider's `recipientRegister` row.
