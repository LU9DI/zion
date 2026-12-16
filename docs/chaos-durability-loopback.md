# Chaos/durability — loopback multi-process (pre-registered criteria)

Scope: loopback only, cooperative holders, single host. This proves nothing
about public-network durability, NAT, mTLS defaults, or adversarial holders.

Criteria registered before implementation (test: `test/chaos-durability-loopback.test.js`):

- C1: 20 holder **processes** (distinct PIDs, own identity/store/transport)
  receive one envelope as erasure shards k=10/n=20; placement 20/20.
- C2: SIGKILL 6 holder processes and bit-flip the on-disk shard files of 4
  other live holders. Recovery must succeed with exactly 10 valid shards
  (corrupted shards excluded by digest) and be byte-identical (SHA-256 equal).
- C3: A trusted signed revocation delivered to 1 of the remaining valid
  holders drops recovery to 9 valid shards and it fails closed
  (`insufficient-valid-shards`, no partial envelope).
- C4: The revoked holder refuses a new shard store for the revoked chunk
  (`content-revoked`) while its socket stays up.
