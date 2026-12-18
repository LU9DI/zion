# EpochAlpnGuard (opt-in, unwired)

Client-side ALPN negotiation discipline for the epoch plane, in the
spirit of RFC 7301, RFC 8446 §4.2.1/§9.2 and RFC 9001 §8.1 (ALPN
mandatory for QUIC-style transports; the selected protocol must be
one the client offered). `enabled` defaults to `false`; nothing is
wired, no timers, no clock, no RNG, default/wire behavior unchanged.

## Why

Negotiation (night42) pins version/capability agreement against
downgrade, transport-parameter (night61) admits the advertised
parameter set, early-data/session-ticket own 0-RTT and resumption
state, hello-retry (night75) owns the retry sequence — none owns
the ALPN offer/select sequence, so a server selecting a protocol
never offered, selecting twice (duplicate extension), selecting an
empty/over-long/non-printable name, omitting the selection where
the transport requires one, or resuming under a different protocol
than negotiated would pass every other guard.

## Semantics

One instance per connection attempt. The caller reports
`noteOffer({protocols})` (client's names in preference order),
then exactly one of `noteSelection({protocol})` /
`noteNoSelection()`, and optionally
`checkResumption({protocol})` (protocol bound to a ticket /
early-data context, `null` when none). Names are opaque and
case-sensitive; server preference is legal — any offered name may
be selected and the verdict carries its 0-based preference rank.

Denials are fail-closed and unmutated (only the denials counter
moves), in fixed order per call: `already-offered`, `offer-empty`,
`offer-too-large` (over `maxOffered`, default 8, range 1–32),
`offer-name-empty`, `offer-name-too-long` (>255 bytes, RFC 7301
`opaque<1..255>`), `duplicate-offer`, `no-offer`,
`already-selected`, `already-no-selection`, `empty-selection`,
`selection-too-long`, `selection-invalid-characters`,
`selection-not-offered`, `selection-required` (absence while
`requireSelection`, default `true`), `selection-pending`,
`resumption-missing-protocol`, `resumption-mismatch`,
`resumption-unexpected-protocol`.

Exact-keys validation; invalid shape/type throws unmutated.
Non-printable characters in a locally offered name are a caller
bug and throw; the same bytes in a server selection are a peer
violation and are denied. Disabled admits everything and records
nothing; `reset()` throws when disabled. `snapshot()` exposes
counts/flags only — never protocol names.

## Limits

Verdict only: parses no wire, sends no alert, verifies no
transcript hash. Caller must report the real authenticated
offer/selection and abort the handshake on any denial. Not
version/capability negotiation, not transport-parameter
admission, not early-data replay or ticket validation. No
WAN/NAT claim; the external 72h canary remains Lucas's gate
(hosts/cost/CA/genesis/TTL).
