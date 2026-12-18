# EpochVersionInformationGuard (opt-in, default off, unwired)

Client-side QUIC `version_information` / compatible version
negotiation discipline for the epoch plane, in the spirit of
RFC 9368 and RFC 9369. Nothing wires this guard yet;
`enabled` defaults to `false`, in which case every event is
admitted and nothing is recorded, so default/wire behavior is
unchanged. No timers, no RNG, no clock.

## Why

Generic epoch negotiation (night42) pins an agreed
version/capability set, and transport-parameter presence
(night61) checks parameter shape — but nothing binds the
version actually used on the wire to the `version_information`
each side declares. Without that binding, a forged Version
Negotiation packet listing the client's own version, a server
switching to a version the client never offered or that is not
declared compatible, a server available-list that strips the
client's chosen version, or a quiet pick of a less-preferred
common version all pass every other guard: exactly the silent
downgrade compatible version negotiation exists to catch.

## Contract

One instance per connection, observing from the client's side.
Config: `supportedVersions` (1..16 unique non-zero
non-reserved uint32, default `[1]`) and `compatibleVersions`
(map version → 1..16 versions it may compatibly switch to,
never itself). Report, in wire order, aborting on any denial:

1. `noteClientInitial({version})` — once, locally supported.
2. `noteVersionNegotiation({versions})` — optional, once;
   1..32 unique, must not list the client's used version
   (reserved versions allowed: greasing).
3. `noteClientInitialAfterVersionNegotiation({version})` —
   required after VN; offered, supported, different.
4. `noteClientVersionInformation({chosenVersion,
   availableVersions})` — chosen equals the wire version and
   is in the available list (client preference order).
5. `noteServerInitial({version})` — in the client's available
   list; equal to the final client version or a declared
   compatible switch.
6. `noteServerVersionInformation({chosenVersion,
   availableVersions})` — chosen equals the server wire
   version, is in the server's list, that list still contains
   the client's chosen version, and no client-preferred common
   version was skipped.

Denials are fail-closed and unmutated (only the denials
counter moves); invalid input shape throws unmutated.
`snapshot()` exposes counts/flags only, never a version
number. `reset()` restores initial state (throws when
disabled).

## Limits

Verdict only: parses no wire, verifies no transport-parameter
encoding, sends no alert. The caller must report honestly, in
wire order. No WAN/NAT claim; the external 72h canary remains
a separate gate. Wiring (`enabled=true` anywhere) is a
separate later decision.
