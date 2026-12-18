# Epoch key-usage guard (opt-in, unwired)

`EpochKeyUsageGuard` bounds how much one epoch's key material
may be used per peer on the epoch plane: cells, bytes and age
spent under the pinned epoch, a warning band so rekey can be
scheduled early, and a fail-closed stop at the budget. AEAD
safety degrades with use — nonce/counter space is finite and
per-key invocation/byte limits (why TLS 1.3 / QUIC mandate key
update) are a hard cryptographic bound. Without this, a
long-lived session never rolls its epoch and silently walks
toward counter exhaustion. This guard is that accounting
decision and nothing else: it derives no keys, encrypts
nothing, parses no wire, authenticates nobody, and starts no
timers.

## Semantics

- **Default off.** `enabled: false` (default): `tryUse` allows
  with reason `disabled` and holds no state; state calls
  throw. Default behavior and wire are unchanged.
- **Pinned epoch.** `register(peerId, epoch, nowMs)` pins the
  peer's current epoch with zero usage. `tryUse(peerId, epoch,
  bytes, nowMs)` is the pre-send check for one cell: it commits
  usage atomically with the check, or denies whole and mutates
  nothing. A mismatched epoch denies (`epoch-mismatch`) —
  usage is never booked against an epoch other than the pinned
  one.
- **Budgets fail closed.** Exceeding `maxCellsPerEpoch`
  (default 2^20) denies `cell-budget-exhausted`; exceeding
  `maxBytesPerEpoch` (default 2^30) denies whole
  `byte-budget-exhausted` (never partially booked); at age
  >= `maxEpochAgeMs` (default 1 h, exclusive deadline) any use
  denies `epoch-expired` even with budget left. Budget/age
  denials carry `rekeyRequired: true`; the only way forward is
  `noteRekey`.
- **Warning band.** Once any dimension (cells, bytes, age)
  reaches `warnAtPercent` (default 80) of its budget, admitted
  cells return `rekey-advised` instead of `within-budget`, so
  rollover is scheduled before the hard stop.
- **Rekey.** `noteRekey(peerId, newEpoch, nowMs)` asserts fresh
  key material is installed: `newEpoch` strictly greater, at
  most `maxEpochJump` (default 1) ahead. Usage resets, the age
  clock restarts, retired usage is returned and counted. Early
  rekey is always allowed (no minimum lifetime), so a suspected
  compromise can roll immediately.
- **Bounds.** Peer table `maxPeers` (default 256), no eviction
  (eviction would forget spend and reopen the budget); epoch
  space 0..2^32-1; per-cell `maxCellBytes` (default 65536);
  unknown peer throws creating nothing; duplicate register
  throws; per-peer clock regression throws unmutated;
  age-deadline overflow throws.
- **Leaving.** `unregister(peerId, nowMs)` throws while a rekey
  is required (exhausted/expired) — the spent epoch must be
  rolled or explicitly discarded via counted `abandon()`, never
  silently forgotten and re-minted under the same epoch.
- **Snapshot** counts only, no peer IDs.

## Caller contract

Register at handshake with the negotiated epoch; ask `tryUse`
before sealing each cell and seal only on allowed, under
exactly the epoch asked about; treat `rekey-advised` as
schedule-the-rollover-now and any `rekeyRequired` denial as
stop-and-roll before the next cell; `noteRekey` only after the
new epoch's keys are actually installed. Pairs with the queued
transition guard's `advance()` (receiver acceptance) and the
sequence allocator's rollover (sender seq restart) at wiring.
This guard is permission about key usage, never about volume,
size or trust: every other queued guard still bounds the send.

## Non-claims

Not key derivation, AEAD, nonce management, a rekey handshake,
authentication, or persistence (restart forgets spend —
re-register at the current epoch only if spend is known zero,
else roll first). Default budgets are conservative
placeholders, not a cryptographic claim for any specific
cipher; wiring must set them from the actual AEAD's per-key
limits. No WAN/NAT/public-network claim; local evidence only,
the external 72h canary remains a separate gate.
