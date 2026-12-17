# ReplayGuard per-peer cap (opt-in)

`new ReplayGuard({ maxEntriesPerPeer })` (default `null` = legacy global cap
only) bounds how many unexpired replay entries one identity may hold. A
flooding/churning peer then exhausts only its own quota instead of filling
the whole cache and fail-closing admission for every other peer until TTL
expiry (the residual DoS noted in THREAT_MODEL). Entries are never evicted
early — eviction would reopen the replay window; quota returns only on
expiry. Counts are bounded by `maxEntries`, rebuilt and enforced on
`restore()`, and invalid caps fail closed at construction.

Residual: many distinct Sybil identities can still fill the global cap
(each under its quota); that remains bounded by upstream admission
(allowlist/voucher/PoW tiers), not by this guard. No default behavior,
wire format, or external canary gate changes.

## Wiring (transport flag + public profile)

`new PeerTransport({ replayMaxEntriesPerPeer })` (default `null` = legacy
global cap only, exact previous behavior) constructs the default guard
with the cap; combining it with an injected `replayGuard` throws instead
of silently ignoring one policy, and invalid caps fail closed at
construction. The public-network profile forces the cap (default
16384, operator-adjustable in 1..100000, disabling is a refused
downgrade): 16384 exceeds the authenticated rate budget over the 120s
replay TTL (100/s refill + 128 burst = 12128), so it never binds a peer
inside its rate budget, yet one identity can hold at most ~16% of the
100k global cache instead of filling it and fail-closing every other
peer. Relay endpoint guards remain legacy-global (separate slice).
