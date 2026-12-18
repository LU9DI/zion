# EpochTlsRecordGuard (opt-in, unwired, default off)

TLS 1.3 record-layer discipline for the epoch plane, in the
spirit of RFC 8446 section 5 (record protocol) and Appendix
D.4 (middlebox compatibility). One instance per connection;
state is kept per direction. Disabled (the default) it
admits everything and records nothing, so default/wire
behavior is unchanged. No timers, no clock, no RNG.

## Why

Queued neighbours own adjacent layers — alerts, Finished,
extensions, key schedule, QUIC packet coalescing/padding —
but none owns the TLS record header itself. Without this
owner, an encrypted record whose outer type is not
`application_data`, a plaintext `application_data` record,
a `legacy_record_version` other than `0x0303` (or `0x0301`
on an initial ClientHello only), an over-long fragment, a
zero-length handshake/alert fragment, application data
under handshake keys (or handshake/alert under early
keys), records under retired keys after handshake
completion, or a malformed/duplicated/premature middlebox
`change_cipher_spec` passes every other guard.

## API

`new EpochTlsRecordGuard({ enabled, allowMiddleboxCcs,
allowLegacyInitialVersion, allowZeroLengthAppData })` —
all booleans; `enabled` defaults false, the three options
default true.

`noteRecord({ direction, contentType, innerContentType,
legacyVersion, fragmentLength, protectionLevel,
handshakeComplete, initialClientHello, ccsValue })` in
wire order. `direction` is `'sent' | 'received'`;
`contentType` the outer type (20 CCS, 21 alert, 22
handshake, 23 application_data); `innerContentType` the
decrypted inner type for encrypted records, `null` for
plaintext; `protectionLevel` is `'plaintext' | 'early' |
'handshake' | 'application'`; `ccsValue` is the single CCS
byte for type 20, else `null`. Returns
`{ admitted, reason }`.

Rules: encrypted records carry outer type 23 with a known
inner type bound to their keys (early: application data
only; handshake: alert/handshake; application: any);
plaintext is never application_data; plaintext/early/
handshake only before handshake completion in that
direction, application only after, completion never
regresses; version `0x0303` except an initial ClientHello
(plaintext handshake, first record in its direction) may
use `0x0301`; fragment at most 2^14 plaintext / 2^14+256
ciphertext; zero-length handshake/alert denied, zero-length
application data gated by option; CCS is plaintext, one
byte of value 1, once per direction, after that direction's
first plaintext handshake record and before completion.

Denials are fail-closed and unmutated (only the denials
counter moves), in a fixed check order. Invalid input
shape/type throws unmutated. `reset()` restores initial
state (throws when disabled). `snapshot()` exposes
counts/flags only — never a content type or version.

## Limits

Verdict only: parses no wire, decrypts nothing, sends no
alert. The caller must report the real header fields and
inner type and abort on denial; fictional reports give a
fictional verdict. Simplified RFC 8446: no record
fragmentation/reassembly of handshake messages, no
key-update epoch tracking, no DTLS. No WAN/NAT claim;
evidence is local/synthetic until the external 72h canary
gate, which stays Lucas's call.
