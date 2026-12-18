# Epoch message reassembly guard (opt-in, unwired)

`EpochMessageReassemblyGuard` bounds reassembly of payloads that span
several epoch cells. It is **disabled by default** (`enabled: false`),
not wired into any transport path, starts no timers, parses no wire
frames and authenticates nobody: the caller feeds authenticated
fragments to `offer()` and polls `prune()`.

## Why

The epoch plane orders cells, suppresses duplicate sequence numbers,
bounds datagram size (so cells are not IP-fragmented) and bounds
per-peer volume/order/timing — but nothing owned assembling a
multi-cell payload. The naive version is a memory-amplification
surface: many half-open messages pinning buffered bytes forever,
conflicting fragments making the result arrival-order-dependent, a
changing `fragmentCount` moving the completion goalposts, and a
sliding expiry a slow drip can extend indefinitely.

## Semantics

- **Disabled:** `offer()` returns a copy of the fragment with status
  `disabled` and holds no state; `forget()`/`prune()` throw. Default
  behavior and wire are unchanged.
- **Enabled:** `offer(peerId, messageId, fragmentIndex, fragmentCount,
  payload, nowMs)` buffers a copy. Non-final fragments of a message
  share one length; the final fragment may be shorter, never longer.
  A disagreeing `fragmentCount`, a length-rule break, or an index
  already held with different bytes is rejected whole
  (`fragment-count-conflict` / `fragment-size-mismatch` /
  `fragment-conflict`) mutating nothing — the first authenticated copy
  of an index wins. An exact repeat reports `duplicate` and is not
  double-counted.
- **Bounds fail closed, never evict:** `maxPeers` (64),
  `maxMessagesPerPeer` (8), `maxFragmentsPerMessage` (64),
  `maxFragmentBytes` (4096), `maxMessageBytes` (65536),
  `maxBufferedBytesPerPeer` (131072), `maxBufferedBytesGlobal`
  (1048576). Crossing any bound denies the fragment whole
  (`table-full` / `peer-message-limit` / `message-too-large` /
  `byte-budget-full`); a message whose minimum possible total already
  exceeds `maxMessageBytes` is denied before buffering.
- **Absolute expiry:** an assembly dies `assemblyTtlMs` (30000) after
  its first fragment regardless of later fragments. `offer()` to an
  expired assembly drops it (counted) and starts fresh; `prune()`
  drops all expired assemblies; `forget()` is the explicit discard.
- **Completion:** when every index is present, `offer()` returns
  `complete` with the payload assembled in index order and frees its
  bytes. Re-offering the same fragments afterwards starts a new
  assembly — replay suppression of the underlying cells belongs to
  the duplicate suppressor upstream.
- Clock regression and invalid inputs throw, mutating nothing.
  `snapshot()` returns counts only — no peer/message IDs, no payloads.

## Non-claims

Local, in-process evidence only (synthetic IDs, fake clock, seeded
randomized shuffle). No wire format is defined or changed, no
fragmentation sender is provided, and nothing here claims WAN/NAT or
public-network behavior. The external 72h canary remains a separate
gate (hosts/cost/CA/genesis/TTL).
