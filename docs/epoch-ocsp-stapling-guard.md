# Epoch OCSP stapling guard (opt-in, unwired)

`EpochOcspStaplingGuard` (`src/epoch-ocsp-stapling-guard.js`) is a
fail-closed, default-off (`enabled: false`), unwired discipline
guard for OCSP stapling on the epoch plane, in the spirit of
RFC 8446 §4.2.8 (`status_request`), RFC 6066 §8 / RFC 6961
(`status_request_v2`, `ocsp_multi`) and RFC 6960 (response status
and freshness). No timers, no clock, no RNG; ages are
caller-reported second counts. Default/wire behavior is unchanged
until a separate wiring decision enables it.

## Why

Neighbouring guards own adjacent layers — extension placement
(night80, positions `status_request` by name only), certificate
request (night82), signature algorithms (night78), session
tickets (nights 39/64), PSK binder (night83) — but none owns the
request/staple binding. Without it, an unsolicited staple, a
staple of a type never offered, a revoked/unknown status accepted
as good, a bad signature, an unauthorized responder, a stale or
expired response, a nonce mismatch, or a retry request that
silently changes the offered types/responder list passes every
other guard.

## API

One instance per connection. Caller reports in wire order:

- `noteRequest({phase, types, responderIds, extensionTypes,
  nonceRequested})` per ClientHello carrying `status_request`
  (`phase`: `'initial' | 'retry'`; `types`: `'ocsp' |
  'ocsp_multi'`; `responderIds`: ResponderID hashes as hex, empty
  = any authorized responder; `extensionTypes`: OCSP request
  extension type numbers).
- `noteResponse({stapled, statusType, responseCount,
  responseBytes, certStatus, signatureValid,
  responderAuthorized, thisUpdateAgeSec, nextUpdateInSec,
  nonceMatches})` once for the server's CertificateEntry outcome.
- `reset()` (throws when disabled), `snapshot()` (counts/flags
  only, never a responder id).

Options (all optional): `enabled` (false), `allowStapling`
(true), `allowMulti` (false), `requireStapling` (false),
`requireGood` (true), `maxResponderIds` (8),
`maxResponderIdBytes` (64), `maxExtensions` (8),
`maxResponseBytes` (65536), `maxResponses` (8), `maxAgeSec`
(86400).

## Rules

- Request: one initial + at most one retry with identical type
  set, responder-id list and nonce flag; 1–2 unique known types;
  `ocsp_multi` needs `allowMulti`; bounded unique responder ids
  and extension types in [0, 65535].
- Response: at most one; stapling without a request is denied;
  no request + no staple is admitted (legacy outcome);
  `requireStapling` makes a requested staple mandatory; a staple
  must use an offered type, bounded bytes, count exactly 1 for
  `ocsp` (1..`maxResponses` for `ocsp_multi`); `revoked` always
  denied, `unknown` denied under `requireGood`; signature and
  responder authorization required; `thisUpdate` age bounded by
  `maxAgeSec`, present `nextUpdate` must be future; requested
  nonce must match, unrequested nonce claim is spurious; a
  non-stapled outcome must report canonical empty fields.
- 39 fail-closed unmutated denial reasons in fixed order;
  exact-keys validation, invalid shape throws unmutated.

## Caller contract and non-claims

Verdict only: parses no wire, fetches no OCSP response, validates
no certificate chain, sends no alert. The caller must report the
real wire values, verify the OCSP signature and responder
authorization (including the listed-responder match) itself, and
abort on denial. Not extension placement, certificate request,
revocation-list management or resumption. No WAN/NAT claim; the
external 72h canary remains Lucas's gate
(hosts/cost/CA/genesis/TTL).
