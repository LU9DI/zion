# EpochGreaseQuicBitGuard (opt-in, default off, unwired)

QUIC `grease_quic_bit` discipline for the epoch plane, in the
spirit of RFC 9287 over RFC 9000's fixed bit. Nothing wires
this guard yet; `enabled` defaults to `false`, in which case
every event is admitted and nothing is recorded, so
default/wire behavior is unchanged. No timers, no RNG, no
clock.

## Why

Reserved/fixed bits (night68) drop any incoming clear fixed
bit and fault any outgoing one — with no negotiated
exception — and transport-parameter presence (night61) checks
parameter shape. Nothing owns the negotiation that makes a
clear fixed ("QUIC") bit legitimate: sending the
`grease_quic_bit` transport parameter (empty value) permits
the peer to set the QUIC bit to 0 or 1, and only then.
Without that owner, wiring either greases toward a peer that
never opted in (packets dropped, connection black-holes) or
never greases at all (the bit ossifies). Wiring note: this
guard's negotiated exception must be consulted before
night68's unconditional fixed-bit drop, or greased packets
will be dropped anyway.

## Contract

One instance per connection, either role; the two
declarations may be noted in either order (client: local
first; server: peer first). Report honestly, in wire order:

1. `noteLocalTransportParameters({greaseQuicBitDeclared,
   valueLength})` and `notePeerTransportParameters(same)` —
   each once; a declared parameter must have an empty value,
   a value without the declaration is contradictory, and
   declarations never change mid-connection.
2. `noteOutboundPacket({packetKind, fixedBit})` — fixedBit 1
   always admissible; fixedBit 0 only after the peer's
   declaration is known and true. Denial = local bug, do not
   send.
3. `noteInboundPacket({packetKind, fixedBit})` — fixedBit 1
   always admissible; fixedBit 0 only if we declared. Denial
   = drop the packet, never a connection error (the bit is
   unauthenticated; latching would be an off-path kill
   switch).

`packetKind` is `initial`, `zero-rtt`, `handshake`, `retry`,
`one-rtt`, or `version-negotiation`; a Version Negotiation
packet has no QUIC bit, so reporting one is denied rather
than judged on a bit that does not exist.

Optional local anti-ossification policy (not an RFC
requirement): `greaseExerciseWindowPackets` (default `0` =
off). When > 0 and the peer declared, at most that many
consecutive outbound fixedBit-1 packets are admitted before
a greased packet must be sent, so the permission is actually
exercised on the path.

Denials are fail-closed and unmutated (only the denials
counter moves); invalid input shape throws unmutated.
`snapshot()` exposes counts/flags only. `reset()` restores
initial state (throws when disabled).

## Limits

Verdict only: parses no wire, reads no transport-parameter
encoding, chooses no bit values. The caller must report
honestly, in wire order. No WAN/NAT/middlebox claim; the
external 72h canary remains a separate gate. Wiring
(`enabled=true` anywhere, and ordering vs night68) is a
separate later decision.
