# Epoch MTU guard (opt-in, unwired)

`EpochMtuGuard` bounds the size of one datagram toward a peer
on the epoch plane. Oversized datagrams invite IP
fragmentation (one lost fragment loses the whole cell,
middleboxes drop fragments, reassembly amplifies memory),
while a path that silently drops large datagrams (MTU black
hole, ICMP packet-too-big filtered) wedges the session:
heartbeats pass, full-size cells vanish, retransmits repeat
the same oversized size. This guard is the DPLPMTUD-style
middle path (RFC 8899 in spirit, no wire format) and nothing
else: it sends nothing, parses no wire, fragments nothing,
and starts no timers.

## Semantics

- **Default off.** `enabled: false` (default): `trySend`
  allows with reason `disabled` and holds no state; state
  calls throw. Default behavior and wire are unchanged.
- **Base MTU.** `register(peerId, nowMs)` pins
  `currentMtuBytes = baseMtuBytes` (default 1200, the
  QUIC-safe floor). `trySend` allows datagrams at/below the
  current MTU (`within-mtu`) and denies larger ones whole
  (`exceeds-mtu`, exact current MTU returned, nothing
  mutated). The caller splits cells across datagrams itself.
- **Probing up.** `beginProbe(peerId, probeBytes, nowMs)`
  opens at most one outstanding probe per peer, strictly
  above the current MTU and at most `maxMtuBytes` (default
  9000), with an exclusive deadline (`probeTtlMs`, default
  5000). Re-beginning while pending is refused unmutated.
  After any resolution (confirm, fail, expiry, black-hole or
  path-change cancellation) `probeCooldownMs` (default
  30000) must pass before the next probe. While pending,
  oversized datagrams up to `probeBytes` are admitted only
  as probes (`mtu-probe`), at most `maxProbeSends` (default
  3); beyond that, `probe-send-budget` denial.
- **Promotion.** `confirmProbe` is the caller's assertion
  that a probe datagram was acknowledged before its
  deadline; it promotes `probeBytes` to the current MTU and
  clears the large-loss streak. Mismatched/absent/expired
  confirmation throws; an expired probe is counted and never
  promoted. `failProbe` discards; `expire` is the timer-free
  poll (expiry also applies lazily, counted once).
- **Black-hole step-down.** `noteLost` of a datagram larger
  than `minMtuBytes` (default 576) and at most the current
  MTU builds a consecutive-large-loss streak; `noteAcked` of
  such a datagram resets it. Small ack/loss touch no streak.
  At `blackholeLossThreshold` (default 3) the MTU steps down
  to `max(minMtuBytes, floor(3/4 * currentMtuBytes))`, the
  streak resets, and any outstanding probe is cancelled
  (counted, cooldown applies). The MTU never goes below
  `minMtuBytes`. Ack/loss above the current MTU throws
  unmutated, except a probe-sized loss, counted as
  `probe-loss` without feeding the streak.
- **Path change.** `notePathChange` (caller's assertion the
  validated path changed; pairs with the path-validation
  guard's promotion) resets the MTU to base, cancels any
  probe (counted) and clears the streak. The probe cooldown
  is not cleared, so flapping cannot mint fresh probes.
- **Bounds fail closed.** `maxPeers` (256) with no eviction,
  `maxDatagramBytes` (65536), unknown peer throws creating
  nothing, duplicate register throws, per-peer clock
  regression and probe-deadline overflow throw unmutated,
  `minMtuBytes <= baseMtuBytes <= maxMtuBytes` enforced at
  construction. `unregister` throws while a probe is
  pending; `abandon` is the counted discard. `snapshot()`
  returns counts only — no peer IDs (MTU distribution as
  peer counts at min / at base / above / below base).

## Caller contract

Register at handshake; ask `trySend` before each datagram
and split cells to fit the returned `currentMtuBytes`; grow
only via `beginProbe` + a probe admitted as `mtu-probe` +
`confirmProbe` on an acknowledgement bound to that probe
datagram; report ack/loss per datagram size honestly;
`notePathChange` only after the new path is validated. This
guard governs datagram *size*, never aggregate volume:
egress, fair-share, flow-credit, cwnd and pacing still bound
the send.

## Non-claims

Not path discovery, ICMP handling, fragmentation/reassembly,
congestion/flow control, a sender, timer, or wire format;
not persistence (restart forgets learned MTUs, fail-closed
to base). Loss attribution is the caller's: congestion loss
misreported as large-datagram loss shrinks the MTU (safe,
slower), never grows it. No WAN/NAT/public-network claim —
evidence is local only; the external 72h canary remains a
separate gate.
