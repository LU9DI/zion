# EpochDelegatedCredentialGuard

Opt-in, unwired, default off. TLS delegated-credential
discipline for the epoch plane, in the spirit of RFC 9345
(`delegated_credential`). One instance per connection.

Neighbours own adjacent layers — extension presence by name
(night80), signature-algorithm negotiation (night78),
CertificateRequest client-auth discipline (night82),
certificate compression (night90) — but none owns delegated
credentials. Without this guard, a credential the receiver
never offered to accept, one riding an intermediate/root
entry, a `valid_time` beyond the seven-day ceiling, an
already-expired credential or one outliving its certificate,
a missing DelegationUsage marker, a delegated key whose
family does not match the expected CertificateVerify scheme,
or a CertificateVerify ignoring the delegated key passes
every other guard.

## Semantics (enabled only)

- Options: `enabled` (default `false`), `role` (`client`
  default | `server`), `maxValidSeconds` (default 604800,
  integer in [1, 604800]; a deployment may only lower the
  RFC 9345 ceiling). No timers, no RNG; time is injected per
  credential event (`nowMs`), never read from a clock.
  Disabled admits everything and records nothing, so
  default/wire behavior is unchanged; `reset()` throws when
  disabled.
- `noteOffer({direction, message, schemes})` — `direction`
  `local` | `peer`, `message` `client-hello` |
  `certificate-request`, `schemes` a non-empty list of
  distinct known expected-CertificateVerify schemes. The
  client offers only in ClientHello (server credential), the
  server only in CertificateRequest (client credential). At
  most one offer per direction.
- `noteCredential({direction, entryPosition,
  validTimeSeconds, certNotBeforeMs, certNotAfterMs, nowMs,
  expectedScheme, signatureScheme, publicKeyFamily,
  certKeyFamily, delegationUsagePresent, spkiLength,
  signatureLength})` — at most one credential per sender
  (stricter local policy). It must ride the end-entity entry,
  carry DelegationUsage, be covered by a receiver offer
  naming `expectedScheme`, have `validTimeSeconds` in
  [1, `maxValidSeconds`], be unexpired at `nowMs` (expiry =
  `certNotBeforeMs + validTimeSeconds*1000`; the expiry
  instant itself is expired), not outlive the certificate,
  and have key families matching `expectedScheme` (delegated
  key) and `signatureScheme` (certificate key). Lengths are
  bounded by the wire prefixes (SPKI ≤ 16777215, signature
  ≤ 65535).
- `noteCertificateVerify({direction, scheme,
  usedDelegatedKey})` — at most one per sender. With an
  admitted credential, the verify must use the delegated key
  and exactly its expected scheme; claiming a delegated key
  with no credential is denied.
- 34 fail-closed denial reasons, all unmutated (only the
  denials counter moves), checked in a fixed order. Inputs
  are exact-keys validated; invalid shape/type throws
  unmutated. `snapshot()` exposes counts/flags only — never
  a scheme, family, length or timestamp.

## Caller contract and limits

Report each offer, credential and CertificateVerify
honestly, in wire order, with the real certificate validity
window and presentation time, and abort on any denial. The
guard parses no wire, verifies no signature, sends no alert;
fictional reports give a fictional verdict. One credential
per sender and the expiry/outlive boundaries are stricter
local policies where stated. No extension-presence,
signature-algorithm or CertificateRequest checks
(neighbouring guards). No WAN/NAT claim; the external 72h
canary remains Lucas's gate (hosts/cost/CA/genesis/TTL).
Wiring (`enabled=true` anywhere) is a separate later
decision.
