# Chaos heal cycle — loopback multi-process (pre-registered criteria)

Scope: loopback only, cooperative holders, single host. Proves nothing about
public-network durability, NAT, mTLS defaults, or adversarial holders.

Criteria registered before implementation
(test: `test/chaos-heal-loopback.test.js`):

- H1: 20 holder processes receive one envelope as erasure shards k=10/n=20.
- H2: SIGKILL 6 holders and bit-flip on-disk shards of 4 live holders
  (10 valid remain). Repair onto 10 **fresh** holder processes restores
  20/20 catalog shards in 20 distinct failure domains, repaired=10.
- H3: SIGKILL the 10 original survivors. Recovery from exactly the 10
  repaired shards is byte-identical (SHA-256 equal).
- H4: Shard probing (recover/repair) is bounded-concurrency: at most 8
  fetches in flight, more than 1 (not serial), results in index order with
  unchanged missing/valid semantics (unit test in
  `test/erasure-placement-service.test.js`).
