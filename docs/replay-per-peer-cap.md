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
