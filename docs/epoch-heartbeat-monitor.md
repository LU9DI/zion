# Epoch heartbeat monitor (opt-in, unwired)

`EpochHeartbeatMonitor` (`src/epoch-heartbeat-monitor.js`) is an opt-in
(`enabled: false` by default), unwired per-peer liveness monitor for the
epoch plane. It sends nothing, parses no wire frames, and starts no
timers; the caller drives `tick(nowMs)`, sends probes for peers returned
by `dueProbes(nowMs)`, and records them with `markProbeSent`.

- `observe(peerId, nowMs)` — authenticated inbound activity; creates or
  refreshes a peer and clears `suspect`. Full table fails closed
  (`table-full`, never evicts). A `dead` peer is not revived by traffic:
  `forget()` after a fresh authenticated handshake is required.
- `tick(nowMs)` — `missed = floor(silence / intervalMs)`; `suspect` at
  `suspectAfterMissed` (default 2), `dead` at `deadAfterMissed`
  (default 4), `intervalMs` default 5000. Returns each transition once.
- Probes: due after one silent interval, at most one outstanding per
  peer per interval; never for dead/unknown peers.
- Time must be monotonic non-decreasing; regression throws, mutating
  nothing. `status()` never creates a peer; `snapshot()` is counts only
  (no peer IDs).

Caller contract: on a `dead` transition, stop sending and tear down via
the drain/registry path, then `forget()`; re-admit only via handshake.

Non-claims: not a probe wire format, not authentication, not session
eviction (idle sweeper) or relay scoring; no WAN/NAT/public-network
claim. External 72h canary remains a separate gate.
