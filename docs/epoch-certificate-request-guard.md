# EpochCertificateRequestGuard (opt-in, unwired)

Client-authentication (`CertificateRequest`) discipline for the
epoch plane, in the spirit of RFC 8446 §4.3.2 and post-handshake
authentication (§4.6.2). Default `enabled: false`, unwired, no
timers/clock/RNG; default and wire behavior are unchanged.
Neighbouring queued guards own extension placement (night80) and
server signature schemes (night78, which left client-certificate
unowned); this guard owns the request/response binding.

## API

One instance per connection. The caller reports in wire order:

- `noteRequest({phase, context, extensions, authorityCount,
  oidFilterCount})` — `phase` is `'handshake'` or
  `'post-handshake'`; `context` is the
  `certificate_request_context` as hex (`''` when empty);
  `extensions` lists extension names present; the counts are the
  entries in `certificate_authorities` / `oid_filters` (0 when
  absent).
- `noteResponse({context, certificatePresent,
  certificateVerifyPresent, authorityMatched})` — the client
  Certificate flight answering a request.
- `noteHandshakeComplete()` — once the handshake finished.
- `reset()`, `snapshot()` (counts/flags only, never a context).

Options: `enabled` (false), `requireCertificate` (false),
`allowPostHandshake` (true), `maxRequests` (8), `maxOutstanding`
(2), `maxContextBytes` (255), `maxAuthorities` (32),
`maxOidFilters` (16).

## Rules

- At most one handshake request, before completion, empty
  context. Post-handshake requests only after completion (and
  only if allowed), non-empty even-length hex context within the
  byte cap, unique across the connection (case-insensitive).
  Total/outstanding request bounds apply.
- Extensions: only `signature_algorithms` (mandatory),
  `signature_algorithms_cert`, `certificate_authorities`,
  `oid_filters`; no duplicates; unknown names denied. Counts must
  agree with extension presence and stay within caps.
- Responses answer the oldest outstanding request (FIFO);
  unknown/out-of-order contexts denied. `CertificateVerify` is
  present exactly when a certificate is; `requireCertificate`
  denies an empty Certificate. A presented certificate must match
  a requested authority when authorities were listed; claiming a
  match with no certificate or no authority list is spurious.
- Handshake completion is admitted once, never while a handshake
  request is unanswered.
- Denials are fail-closed and unmutated (only the denials counter
  moves): `unknown-phase`, `handshake-request-after-complete`,
  `duplicate-handshake-request`, `handshake-context-not-empty`,
  `post-handshake-before-complete`, `post-handshake-not-allowed`,
  `post-handshake-context-empty`, `invalid-context`,
  `context-too-long`, `duplicate-context`, `request-limit`,
  `too-many-outstanding`, `duplicate-extension`,
  `unknown-extension`, `signature-algorithms-required`,
  `authorities-empty`, `too-many-authorities`,
  `authorities-without-extension`, `oid-filters-empty`,
  `too-many-oid-filters`, `oid-filters-without-extension`,
  `unsolicited-response`, `response-out-of-order`,
  `unknown-context`, `certificate-without-verify`,
  `verify-without-certificate`, `certificate-required`,
  `authority-mismatch`, `spurious-authority-match`,
  `duplicate-handshake-complete`, `handshake-request-pending`.
  Invalid input shape (caller bug) throws unmutated. Disabled
  admits everything, records nothing, `reset()` throws.

## Limits

Verdict only: parses no wire, validates no chain, signature or
OID, sends no alert. The caller must report the real request
fields, client flight and authority-match result, and abort on
denial. No WAN/NAT claim; the external 72h canary remains a
separate gate.
