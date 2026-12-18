# Epoch hop-limit guard (opt-in, unwired)

`EpochHopLimitGuard` bounds how many times one epoch cell may be
forwarded by relays. Volume/order/timing/trust guards and receiver
duplicate suppression do not stop a forwarding loop: every lap of a
looped cell spends egress/fair-share/cwnd budget at every relay on
the loop, and a relay that re-originates a captured cell with a
fresh hop budget amplifies one cell into unbounded relay work. This
guard is that accounting decision and nothing else: it routes
nothing, parses no wire, authenticates nobody, and starts no timers.

## Semantics

- **Default off.** `enabled: false` (default): `admitOrigin` /
  `admitForward` allow with reason `disabled`, echo the caller's hop
  value unchanged and hold no state; state calls throw. Default
  behavior and wire are unchanged.
- **Identity.** A cell is `(peerId, epoch, seq)` — the identity the
  sequence allocator makes unique and the duplicate suppressor keys
  on. `hopsRemaining` counts forwards still permitted *including*
  the one being asked about: forwarding at `1` admits the last
  forward and returns `nextHopsRemaining: 0` (deliver, do not
  forward); forwarding at `0` denies `hop-budget-exhausted`.
- **Origin.** `admitOrigin(peerId, epoch, seq, requestedHops, nowMs)`
  defaults `requestedHops` to `maxHops` (8). Above `maxHops` denies
  `hop-limit-exceeds-max` unmutated (never silently clamped).
  Originating an already-tracked identity denies
  `cell-already-tracked` — no fresh budget for a known cell.
- **Forward.** `admitForward(peerId, epoch, seq, hopsRemaining,
  nowMs)`: above `maxHops` denies `hop-limit-exceeds-max` (no
  inflated budgets injected by a peer). Against a tracked cell, a
  budget *higher* than the lowest previously admitted denies
  `hop-budget-reset` — the budget only decreases, so an increase is
  a loop lap with a refreshed budget or a replay. The same value
  again is a retransmit re-forward, admitted up to
  `maxForwardsPerLevel` (3) times per level, then
  `forward-attempts-exceeded`. A strictly smaller value is the
  normal next lap. First sighting at `1..maxHops` admits and starts
  tracking; first sighting at `0` denies and tombstones, so a later
  refreshed budget is still caught.
- **Delivery.** `noteDelivered(...)` records terminal delivery
  (budget may be 0) and tombstones the cell: later forwards deny
  `already-delivered`; an inflated delivery budget denies
  `hop-budget-reset` unmutated.
- **Bounded memory, fail-closed.** At most `maxTracked` cells
  (4096), never evicted to make room (evicting would forget a loop).
  Entries expire lazily after `entryTtlMs` (60 s) from last
  admission; a new cell at a full table denies `tracking-full`
  unmutated. `forget()` is the explicit counted discard, `prune()`
  expires stale entries. Clock regression and invalid inputs throw
  mutating nothing. `snapshot()` is counts only — no peer IDs.

## Caller contract

Ask `admitOrigin` before first sending a locally originated cell and
stamp exactly the returned `hopsRemaining`; at a relay ask
`admitForward` with the budget the cell arrived with and forward
only on `allowed`, stamping exactly `nextHopsRemaining`;
`noteDelivered` at terminal delivery. The budget must travel inside
authenticated cell metadata for reset detection to hold against a
malicious relay; unauthenticated, the guard still bounds honest
loops and local fan-out, which is the claim here. Pairs with the
duplicate suppressor, sequence allocator and relay health aging at
wiring time. `maxHops` should be set from the real relay topology
diameter at wiring; 8 is a conservative placeholder.
