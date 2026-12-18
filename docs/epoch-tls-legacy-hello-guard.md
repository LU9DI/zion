# EpochTlsLegacyHelloGuard (opt-in, unwired, default off)

Single owner for TLS 1.3 legacy hello-field discipline on the
epoch plane (RFC 8446 §4.1.2/4.1.3/4.1.4, Appendix D.4).
Neighbours own negotiation (night42), HelloRetryRequest
group/cookie/cipher pinning (night75), extension presence
(night80) and the record header (night87); none owns the
legacy fields inside the hello messages.

## API

```js
import { EpochTlsLegacyHelloGuard } from '../src/epoch-tls-legacy-hello-guard.js';
const guard = new EpochTlsLegacyHelloGuard({
  enabled: true,                    // default false: admit all
  requireNonEmptySessionId: false,  // middlebox-compat shape
  allowTls12Fallback: false,        // sentinel-free TLS 1.2 SH
});
guard.noteHello({ kind, legacyVersion, sessionIdHex,
  compressionMethods, compressionMethod, randomClass,
  negotiatedVersion });
// -> { admitted: true, reason: null }
// -> { admitted: false, reason: '<one of 24 reasons>' }
guard.snapshot(); // counts/flags only, never a session id
guard.reset();    // throws when disabled
```

One instance per handshake. `kind` is `client-hello`,
`server-hello` or `hello-retry-request`; fields that do not
apply to a kind must be `null`. `randomClass` is the caller's
classification of the server random: `normal`,
`hello-retry-constant`, `downgrade-sentinel-tls12` or
`downgrade-sentinel-tls11-or-below`.

## Rules (fail-closed, denials unmutated, fixed order)

- Order: CH first, at most one HRR after it, second CH only
  after an HRR, SH only after the (second) CH, nothing after
  the SH.
- `legacy_version` is `0x0303` on every hello.
- First CH pins `legacy_session_id` (≤ 32 bytes); second CH
  repeats it; SH/HRR echo it exactly.
- Compression is null-only: CH list exactly `[0]`, SH/HRR
  byte exactly `0`.
- HRR negotiates TLS 1.3 and carries the fixed
  SHA-256("HelloRetryRequest") random constant; SH never
  carries that constant and never a downgrade sentinel.
  Below-TLS-1.3 SH is denied unless `allowTls12Fallback`
  admits a sentinel-free TLS 1.2; TLS 1.1-or-below always
  denied.

Invalid shape/type throws `TypeError` unmutated (caller bug);
semantic violations return a denial reason. No timers, no
clock, no RNG, no wire parsing, no hashing, no alert sending.
Default/wire behavior is unchanged while unwired/disabled.

## Limits

Verdict only: the caller must report real hello fields,
classify the server random honestly, and abort on denial.
No extension, cipher-suite, key-share or transcript checks —
those belong to neighbouring guards. No WAN/NAT claim;
evidence is local/synthetic until the external 72h canary
gate (Lucas's call: hosts/cost/CA/genesis/TTL).
