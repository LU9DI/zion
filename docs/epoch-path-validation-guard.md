# Epoch path validation guard (opt-in, unwired)

`EpochPathValidationGuard` decides what may be sent to a peer
whose endpoint changes (NAT rebinding, network switch, relay
failover). Trusting a new endpoint immediately would let a
spoofed source redirect the full epoch stream at a victim
(reflection/amplification); refusing every change wedges honest
migration until idle expiry. This guard is the QUIC-style middle
path, and nothing else: it sends nothing, parses no wire,
performs no cryptography, and starts no timers.

## Semantics

- **Default off.** `enabled: false` (default): `trySend` allows
  with reason `disabled` and holds no state; state calls throw.
  Default behavior and wire are unchanged.
- **Validated endpoint.** `register(peerId, endpointId, nowMs)`
  pins the endpoint validated by the authenticated handshake.
  `endpointId` is an opaque caller string (e.g. a hash of
  address:port or relay route), never exposed by `snapshot()`.
  Sends there are allowed here; egress/fair-share/flow-credit/
  cwnd/pacing still bound them.
- **Candidate endpoint.** `beginValidation` opens at most one
  candidate per peer, with an exclusive challenge deadline
  (`challengeTtlMs`, default 10000). Re-beginning the same
  candidate resets nothing (a flap cannot mint a fresh budget);
  a different candidate while one is pending is refused.
- **Anti-amplification budget.** `noteReceived` credits bytes
  received from the candidate (capped at
  `maxReceivedCreditBytes`, default 262144). `trySend` to the
  candidate is allowed whole-batch only while
  `sent + bytes <= min(amplificationFactor * creditedReceived,
  maxUnvalidatedBytes)` (defaults 3 and 786432). Before any
  byte arrives from the candidate the budget is zero, so the
  challenge is paid for by the packet that triggered migration.
  Over-budget and unknown-endpoint sends are denied whole,
  mutating nothing, with the exact remaining budget.
- **Promotion.** `confirmValidation` is the caller's assertion
  of an authenticated challenge response from the candidate
  before its deadline; it promotes the candidate and discards
  the old endpoint. Mismatched/absent/expired confirmation
  throws; an expired candidate is counted and never promoted.
  `failValidation` discards a candidate; `expire` is the
  timer-free poll (expiry also applies lazily, counted once).
- **Bounds fail closed.** `maxPeers` (256) with no eviction,
  `maxBytesPerCall` (65536), unknown peer throws creating
  nothing, duplicate register throws, per-peer clock regression
  and deadline overflow throw unmutated. `unregister` throws
  while a candidate is pending; `abandon` is the counted
  discard. `snapshot()` returns counts only — no peer or
  endpoint IDs.

## Caller contract

Register only the handshake-validated endpoint. On a packet
claiming the peer from a new endpoint: `beginValidation`,
`noteReceived` its byte count, send the challenge only if
`trySend` allows it, and `confirmValidation` only on an
authenticated response bound to that challenge and endpoint.
This guard governs *where* bytes may go, never aggregate
volume.

## Non-claims

Not authentication, challenge cryptography, NAT traversal,
address discovery, relay selection, congestion/flow control, a
sender, timer, or wire format; not persistence (restart
forgets candidates, fail-closed to the handshake endpoint).
The 3x bound limits reflection toward a spoofed candidate; it
does not prove the candidate is the peer. No WAN/NAT/public-
network claim — evidence is local only; the external 72h
canary remains a separate gate.
