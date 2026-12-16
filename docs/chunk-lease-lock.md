# Cross-process chunk lease lock (pre-registered criteria)

Scope: same host / shared filesystem, loopback/cooperative evidence only.
In-process serialization (`docs/erasure-mutation-serialization.md`) does not
stop two coordinator processes sharing one catalog root from both probing a
degraded erasure set, both storing the same missing shards (double quota),
and the last catalog write regressing a fuller set. The catalog's own
`.catalog.lock` only spans the short catalog rewrite and, if its owner
crashes mid-write, wedges every later mutation behind a timeout forever.

This slice adds a per-chunk lease file (`.chunk-leases/<chunkId>.lease`
inside the catalog root) held by `ErasurePlacementService` across the whole
place/repair (probe + store + catalog record) whenever the catalog provides
`acquireChunkLease` (the real `ReplicaCatalog` does; injected fake catalogs
without it keep the previous in-process-only behavior). `recover()` stays
unleased (read-only). It proves nothing about multi-host/NFS locking,
public-network durability, NAT, or mTLS defaults.

Lease semantics, fail-closed throughout:

- Atomic `open(wx)` creation; owner record `{pid, token, createdAt}`;
  release only unlinks when the token still matches.
- A live owner is never stolen from, however long the repair runs (no
  expiry stealing, so no double-store window); waiters poll up to
  `chunkLeaseWaitMs` (default 120 s), then the mutation fails closed with
  `chunk-lease-busy` and stores nothing.
- A crashed owner is reclaimed only when its pid is dead (`ESRCH`) and the
  lease file is older than `lockDeadGraceMs` (default 1 s), via atomic
  rename-to-quarantine so exactly one contender reclaims. A corrupt/empty
  owner record is reclaimed only after `chunkLeaseStaleMs` (default 30 s).
  Pid reuse therefore fails closed (wait/timeout), never unsafe.
- A symlink or non-file at the lease path throws; it is never followed or
  unlinked. The same dead-owner reclaim applies to `.catalog.lock`.

Criteria registered before implementation
(tests: `test/chunk-lease-lock.test.js`):

- L1: Two OS processes repair one degraded set (10/20 valid) sharing one
  catalog root and one filesystem shard store, with slowed stores widening
  the race: exactly 10 shard stores total, one process repairs 10 and the
  other observes a complete set (`repaired=0`), catalog ends 20/20,
  recovery byte-identical.
- L2: While a lease is held, a repair with a short wait fails closed with
  `chunk-lease-busy` and stores nothing; after release it succeeds.
- L3: A lease owner killed with SIGKILL is reclaimed by the next acquirer
  (dead pid + grace), which then holds and releases normally.
- L4: Leases for different chunks do not block each other; a second
  acquisition of the same chunk times out (`null`) while held.
- L5: A `.catalog.lock` left by a dead pid is reclaimed and the catalog
  mutation succeeds; a lock owned by a live pid is never stolen and the
  mutation fails closed with the lock file intact.
- L6: A symlinked lease path fails closed and its target is untouched.
