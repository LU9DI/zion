# EpochPendingHandshakeGuard (opt-in, unwired)

Bounded, expiring table of in-flight epoch handshakes: the window
between "handshake started" and "session established" is otherwise a
slowloris surface — a peer that never finishes pins its slot (and
per-attempt caller buffers) forever, and re-beginning the same
attempt could keep refreshing its own deadline.

- `enabled` defaults to `false`: `begin()`/`complete()` return
  `{status:'disabled'}`, hold no state, and state calls
  (`abort`, `abortPeer`, `prune`) throw. Default behavior and wire
  are unchanged; nothing is wired to this guard.
- Enabled: `begin(peerId, attemptId, epoch, nowMs)` binds a
  caller-supplied attemptId (16..128 chars, caller's CSPRNG) to one
  peer and epoch until `nowMs + handshakeTimeoutMs` (default
  10000). A live duplicate for any peer is denied unmutated and does
  **not** extend the deadline. Expired attempts are swept before
  bounds are checked.
- Bounds fail closed, never evict: `maxPeers` (64),
  `maxAttemptsPerPeer` (2), `maxAttemptsGlobal` (128).
- `complete(...)` is single-use and exact: same peer, same epoch,
  strictly before the deadline. Peer/epoch mismatch is denied
  without consuming the owner's attempt; expiry is absolute and
  drops the attempt. After epoch rollover, start a fresh attempt
  instead of completing a stale negotiation.
- `abort`/`abortPeer`/`prune` are counted discards; the caller
  polls `prune()` (no timers). Clock regression and invalid input
  throw unmutated. `snapshot()` is counts only — no peer/attempt IDs.

Non-claims: no wire format, no randomness generation, no
authentication by itself, no persistence across restarts (pending
attempts die with the process, which fails closed), no WAN/NAT
claim. Local in-process evidence only; the external 72h canary
remains a Lucas gate (hosts/cost/CA/genesis/TTL).
