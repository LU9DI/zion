# EpochPreferredAddressGuard (opt-in, unwired)

Client-side preferred-address migration discipline for the epoch plane,
in the spirit of RFC 9000 §9.6 and the `preferred_address` transport
parameter (§18.2). `enabled` defaults to `false`; nothing is wired, no
timers, no clock, no RNG, default/wire behavior unchanged.

## Why

A server may advertise, once, a preferred IPv4 and/or IPv6
address+port with a fresh connection ID (1–20 bytes) and a 16-byte
stateless reset token, and the client may migrate there — but only
after handshake confirmation and path validation, never on the
advertisement alone. Transport-parameter (night61) admits the
advertised set (for `preferred_address` only encoded length 42–61 and
server-only), path-validation (night33) budgets sends to an
unvalidated candidate, connection-id/stateless-reset own those
primitives — none owns the preferred-address sequence, so an offer
with no usable address, a zero port, a wrong-length token, a second
offer, a probe before confirmation, or migration to an unvalidated
family would pass every other guard.

## Semantics

One instance per connection. The caller reports
`begin({disableActiveMigration})`,
`noteOffer({ipv4Present, ipv4Port, ipv6Present, ipv6Port,
connectionIdBytes, statelessResetTokenBytes})` (presence/ports/lengths
only — never address, ID, or token bytes), `noteHandshakeConfirmed()`,
`beginProbe({family})` / `noteProbeResult({family, validated})`, and
`migrate({family, connectionIdBytes})`.

`disable_active_migration` does **not** block preferred-address
migration (§18.2 bars active migration, not migration to the server's
preferred address); verdicts carry `preferredAddressExempt` when it was
set, so the distinction is explicit.

Fail-closed, unmutated denials: `already-begun`, `not-begun`,
`already-offered`, `no-address`, `port-without-address`, `zero-port`,
`connection-id-length-invalid` (outside 1–20),
`stateless-reset-token-length-invalid` (not 16), `already-confirmed`,
`no-offer`, `handshake-not-confirmed`, `already-migrated`,
`family-not-offered`, `probe-already-active`, `probe-budget-exhausted`
(`maxProbeAttempts`, default 3), `no-probe-active`, `family-mismatch`,
`family-not-validated`, `connection-id-mismatch` (reported length
differs from the offered one). A failed probe is an admitted report: it
consumes the attempt, clears validation for that family, and the other
family may still be probed. Invalid shape throws unmutated; `reset()`
throws when disabled; `snapshot()` exposes counts/flags only, no
addresses/ports/identifiers. Disabled admits everything and records
nothing.

## Caller contract and limits

Report the real authenticated transport-parameter values (presence,
ports, lengths only) and the real path-validation outcome; stay on the
original path on any denial. The guard parses no wire, holds no
addresses/IDs/tokens, sends no probes, verifies no challenge response.
No WAN/NAT claim; the external 72h canary remains Lucas's gate
(hosts/cost/CA/genesis/TTL).
