# EpochConnectionIdBindingGuard

Opt-in, unwired, default off. QUIC connection-ID binding
discipline for the epoch plane, in the spirit of RFC 9000
§7.3/§17.2. One instance per connection.

Neighbours own adjacent layers — transport-parameter
presence/length/server-only rules (night61), peer-issued CID
sequence lifecycle and rotation (night47), Retry coalescing
and address validation (nights 42/67) — but none binds the
transport parameters to the connection IDs actually used in
the handshake packets. Without this guard, an
`initial_source_connection_id` naming a different CID than
the sender's first Initial used, an
`original_destination_connection_id` that does not echo the
client's first Destination CID, a missing/wrong
`retry_source_connection_id` after a Retry, a client sending
the server-only parameters, a Retry that does not echo the
client's Source CID (or repeats its chosen Destination CID),
or a second client Initial after Retry that does not switch
to the Retry's Source CID passes every other guard — the
mismatch that lets an off-path attacker splice or redirect a
handshake between two connections.

## Semantics (enabled only)

- Options: `enabled` (default `false`) only. No timers, no
  RNG, no clock. Disabled admits everything and records
  nothing, so default/wire behavior is unchanged; `reset()`
  throws when disabled. Connection IDs cross the API as hex
  strings (even length, case-insensitive, `''` is the
  zero-length CID, ≤20 bytes) and are never exposed by
  `snapshot()` (counts/flags only).
- `noteClientInitial({destinationCid, sourceCid})` — once;
  destination 8..20 bytes (client-chosen, RFC 9000 §7.2),
  source 0..20 bytes.
- `noteRetry({destinationCid, sourceCid})` — optional, once,
  after the client Initial, before the server Initial.
  Destination echoes the client's source CID; source is
  1..20 bytes (non-empty is a stricter local policy: a
  zero-length Retry source cannot be bound) and differs from
  the client's original destination CID.
- `noteClientInitialAfterRetry({destinationCid, sourceCid})`
  — required after a Retry before the server Initial;
  destination is the Retry's source CID, source unchanged.
- `noteServerInitial({destinationCid, sourceCid})` — once;
  destination echoes the client's source CID; after a Retry
  the source must equal the Retry's source CID.
- `noteClientTransportParameters({initialSourceCid,
  originalDestinationCid, retrySourceCid})` — once, after the
  client Initial; `initialSourceCid` required and equal to
  the client's source CID, both server-only parameters null.
- `noteServerTransportParameters(...)` — once, after the
  server Initial and the client parameters (wire order);
  `initialSourceCid` equals the server Initial's source CID,
  `originalDestinationCid` equals the client's first
  destination CID, `retrySourceCid` equals the Retry's
  source CID after a Retry and is null otherwise.
- 31 fail-closed denial reasons, all unmutated (only the
  denials counter moves), checked in a fixed order. Inputs
  are exact-keys validated; invalid shape/type throws
  unmutated.

## Caller contract and limits

Report each handshake packet's CIDs and each side's
transport parameters honestly, in wire order, and abort on
any denial. The guard parses no wire, verifies no Retry
integrity tag, sends no alert; fictional reports give a
fictional verdict. No transport-parameter presence, CID
rotation/retirement, or Retry token/address checks
(neighbouring guards). No WAN/NAT claim; the external 72h
canary remains Lucas's gate (hosts/cost/CA/genesis/TTL).
Wiring (`enabled=true` anywhere) is a separate later
decision.
