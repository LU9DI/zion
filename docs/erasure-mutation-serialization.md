# Erasure mutation serialization (pre-registered criteria)

Scope: in-process only, loopback/cooperative evidence. Two concurrent
`repair()` calls for the same chunk (e.g. a heal scheduler racing a manual
repair) previously both probed the same degraded set, both stored the same
missing shards (double quota charge), and the last catalog write could
regress a fuller set to a partial one. Concurrent wire place/repair for one
chunk also raced the seeded k/n params. This slice serializes mutating
operations per chunk; it proves nothing about cross-process races (two
coordinators sharing one catalog still need a catalog-spanning lock),
public-network durability, NAT, or mTLS defaults.

Criteria registered before implementation
(tests: `test/erasure-placement-service.test.js`,
`test/erasure-wire.test.js`):

- M1: Two concurrent repairs of one degraded set (10/20 valid): exactly one
  stores the 10 missing shards, the other then observes a complete set
  (`repaired=0`, `erasure-set-complete`); total shard stores = 10, catalog
  ends 20/20 in 20 failure domains, recovery byte-identical.
- M2: Mutations for different chunks are not serialized against each other
  (a gated repair of chunk A does not block repair of chunk B), and
  `recover()` stays unserialized (read-only).
- M3: The per-chunk queue is bounded (8 running+waiting): excess mutating
  calls fail closed with `mutation-queue-full` and store nothing; after the
  queue drains, a later repair succeeds normally.
- M4: The wire layer serializes place/repair per chunk around its seeded
  k/n params, so concurrent live-peer repairs (loopback) both complete
  without `params not seeded` failures and store each missing shard once.
