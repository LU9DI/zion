# EpochZeroWindowProbeGuard (opt-in, unwired, default off)

Sender-side persist-probe guard for the epoch plane. The flow-credit
gate makes a sender respect the receiver's advertised room and fails
closed at zero credit — but if the receiver later frees room and its
window update is lost, sender and receiver wait on each other
forever (zero-window deadlock). The cure is a persist timer: while
the usable window is zero/tiny and data is pending, occasionally
send a 1-cell probe to elicit a fresh advertisement. This guard owns
only that decision; it sends nothing, parses no wire, authenticates
nobody and starts no timers. The caller polls `admitProbe()` and
feeds only authenticated window advertisements to `noteWindow()`.

## Semantics

- **Disabled (default)** never withholds: `noteWindow` reports
  `disabled` echoing `usableCells`, `admitProbe` allows with reason
  `disabled`, no state is held, `forget`/`prune` throw. Default
  behavior and wire are unchanged.
- **States**: `open` (`usableCells >= minUsableCells`, default 4;
  bulk sending allowed, probe episode resets), `tiny-window`
  (1..3 cells with data pending; bulk must not resume —
  silly-window avoidance — and the episode does **not** reset, so
  trickle updates mint no fresh probe budget), `zero-window`,
  `idle` (nothing pending; no probes owed, episode resets),
  `exhausted`, `tracking-full`.
- **Probes**: first probe due `initialProbeDelayMs` (1000) after the
  episode starts, never immediately; each admitted probe doubles
  the delay (`backoffMultiplier` 2) up to `maxProbeDelayMs`
  (60000); a probe carries `probeCells` (1) cells. Probes to one
  peer are spaced at least `minProbeIntervalMs` (default =
  initial delay) even across episodes, so open/zero flapping
  cannot beat the backoff. After `maxProbes` (12) probes in one
  episode, `admitProbe` denies `probe-budget-exhausted` — the
  caller should fail/drain the session instead of probing forever.
  Only a genuinely open window or pending data clearing ends an
  exhausted episode.
- **Fail-closed bounds**: at most `maxPeers` (256) tracked, never
  evicted (eviction would refill a probe budget); new peer at a
  full table gets `tracking-full` / `unknown-peer`, mutating
  nothing. `prune()` expires only open/idle peers after
  `stateTtlMs` (300000); a blocked peer with pending data never
  expires. `forget()` is the explicit counted discard.
- Clock regression and invalid inputs throw, mutating nothing.
  `snapshot()` is counts only — no peer IDs, no window values.

## Non-claims

Not a probe wire format or sender, not flow control itself (the
flow-credit gate owns credit), not liveness (heartbeat), not
retransmission (RTO/ledger cover data already sent). Restart
forgets episodes. `minUsableCells` 4 and the probe schedule are
placeholders to tune against the real reorder window and RTT at
wiring; a receiver that legitimately frees one cell at a time
needs `minUsableCells` set accordingly or bulk sending waits for
probes. No WAN/NAT/public-network claim; evidence is local only.
