# Epoch Finished guard (opt-in, unwired)

`EpochFinishedGuard` (`src/epoch-finished-guard.js`) is a
fail-closed, default-off (`enabled: false`), unwired discipline
guard for the TLS 1.3 Finished / verify_data binding on the
epoch plane, in the spirit of RFC 8446 §4.4.4 (Finished),
§4.4.1 (transcript hash), §4.4.3 (CertificateVerify) and §7.1
(Finished keys). No timers, no clock, no RNG. Default/wire
behavior is unchanged until a separate wiring decision enables
it.

## Why

Neighbouring guards own adjacent layers — key schedule
(night79, orders the secrets around the Finished messages but
explicitly verifies no Finished MAC or transcript), QUIC
HANDSHAKE_DONE (night70, the 1-RTT confirmation frame, not the
TLS Finished), PSK binder (night83), certificate request
(night82), signature algorithms (night78), early data
(night57) — but none owns the Finished binding itself. Without
it, a client Finished before the server's, a duplicate
Finished, a verify_data of the wrong length for the negotiated
hash, an unverified MAC, a Finished outside the handshake
protection level, a transcript hash that did not progress
between the two Finished messages, or a
certificate/CertificateVerify presence contradicting the
negotiated authentication mode passes every other guard.

## API

One instance per connection. Caller reports in wire order:

- `noteBegin({hash, authMode, clientAuth})` once negotiated
  (`hash`: `'sha256' | 'sha384'`, fixing verify_data and
  transcript-hash length at 32/48; `authMode`:
  `'certificate' | 'psk' | 'psk_dhe'`; `clientAuth`:
  `'none' | 'requested' | 'required'`). Options: `allowPsk`
  (default true), `requireDheWithPsk` (default false),
  `requireMutualAuth` (default false).
- `noteFinished({sender, verifyDataBytes, macValid,
  protectionLevel, transcriptHash, certificatePresent,
  certificateVerifyValid})` once per side, server first.
  `verifyDataBytes` is a length, never the value;
  `transcriptHash` is caller-reported hex and is never exposed
  by `snapshot()`.
- `reset()` (throws when disabled), `snapshot()` (counts/flags
  only).

Denials are fail-closed and unmutated (22 reasons, fixed
order); invalid shape throws unmutated. Disabled admits
everything and records nothing.

## Limits

Verdict only — parses no wire, computes no HMAC or transcript
hash, derives no keys, sends no alert. The caller must report
the real negotiated hash/mode and per-Finished fields, verify
the Finished MAC and CertificateVerify cryptographically, and
abort on denial. A requested-but-absent client certificate is
admitted (the server decides, per RFC 8446); only `required`
makes it mandatory. No WAN/NAT claim; the external 72h canary
remains Lucas's gate (hosts/cost/CA/genesis/TTL).
