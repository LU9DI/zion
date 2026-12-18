# Epoch key-update guard (opt-in, unwired)

`src/epoch-key-update-guard.js` — `EpochKeyUpdateGuard`, `enabled`
default **false**, no timers, not wired into any transport path.
Default behavior and wire are unchanged.

## Why

The key-usage budget guard decides *when* an epoch's key material is
spent (rekey advised/required) and the epoch-transition guard decides
which epoch a receiver accepts, but nothing owned *how* a key update
proceeds (RFC 9001 §6 style). Unchecked: updates before handshake
confirmation or a second update before the peer acked a cell under
the current keys make the phase bit ambiguous; a peer flipping phase
repeatedly forces unbounded rekey churn; discarding old keys
immediately drops in-flight cells while keeping them forever defeats
the update; simultaneous updates are ambiguous for generation
accounting.

## Semantics

One instance per peer/connection. Only counts, a phase bit and
caller-supplied timestamps cross the API; the caller owns key
material, AEAD, frame parsing/sending and any timer.

- Disabled (default): holds no state, every method returns
  `status: 'disabled'`, `reset()` throws.
- Generation starts at 0, `phase = generation % 2`; each accepted
  update increments generation by exactly one and flips the phase.
- `noteHandshakeConfirmed(nowMs)` is idempotent. `initiate(nowMs)` is
  denied unmutated (reason returned) before handshake confirmation,
  while our previous update is unacked, while a peer update is
  unacked by us, below `minCellsBetweenUpdates` cells sent since the
  last update (default 1024, fed by `noteCellsSent`), or inside
  `minUpdateIntervalMs` (default 1000). `noteUpdateAcked(nowMs)`
  clears the in-flight update; acking with none in flight throws.
- `notePeerUpdate(nowMs)` accepts a peer phase flip and owes an ACK
  (`noteAckSent(nowMs)`; acking with none owed throws). Peer
  violations latch `state: 'failed'` — update before handshake,
  simultaneous update, second peer update before our ACK, peer
  updates closer than `minPeerUpdateIntervalMs` (default 1000) —
  cleared only by `reset()`. A latching event mutates nothing else.
- Old-key grace: each accepted update sets a discard deadline
  `nowMs + oldKeyGraceMs` (default 3000). `classifyPhase(bit, nowMs)`
  returns `current`, `previous` (only inside the grace window), or
  `stale` (drop the cell, fail-closed). `canDiscardOldKeys` /
  `noteOldKeysDiscarded` gate the caller's key destruction;
  discarding early throws.
- Invalid input and clock regression throw unmutated. `snapshot()`
  is counts plus state/flags only — no peer IDs, no key material, no
  timestamps.

## Non-claims / limits

Decides only: no key derivation, no AEAD, no wire parsing, no frame
sending, no timers. Simultaneous updates are rejected rather than
resolved (conservative restriction; a future slice could define a
tie-break). A buggy peer is indistinguishable from a hostile one —
same safe latch. No WAN/NAT/public-network claim; real-path
interoperability is a question for the external 72h canary, which
remains Lucas's gate (hosts/cost/CA/genesis/TTL). Wiring (phase-bit
handling in the cell path, update triggers from the key-usage
guard, ACK call sites) is a separate, later slice.
