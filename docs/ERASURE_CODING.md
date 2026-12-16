# Erasure coding (Reed-Solomon k=10/n=20)

`src/erasure-coding.js` is a systematic Reed-Solomon code over GF(256)
(polynomial 0x11d), dependency-free. Default `k=10, n=20`: any 10 of the
20 shards reconstruct the input, tolerating loss or corruption of any 10
shards at 2x storage overhead — versus triple replication's 3x overhead
tolerating only 2 losses. Parameters are configurable within
`1 <= k < n <= 64`; input is bounded to 64 MiB per call.

- Shards 0..k-1 are systematic (the padded data itself); shards k..n-1 are parity.
- Each shard carries a SHA-256 digest. On decode, corrupt, duplicate, or
  malformed shards are excluded and treated as missing; fewer than k valid
  shards fails closed with `REA_ERASURE_INSUFFICIENT_SHARDS`.
- If the caller supplies `originalDigest`, reconstruction is verified
  against it, so a forged shard with a recomputed digest is caught
  (`REA_ERASURE_DIGEST_MISMATCH`) instead of silently corrupting output.
- Callers must code ciphertext envelopes, not plaintext: erasure coding
  provides durability, not confidentiality, and any k shards reconstruct
  whatever was coded. It is not proof of possession or availability.

Measured locally (Node, this repo's tests): 4 MiB encode ~250 ms,
parity-only decode ~236 ms; overhead <2.01x on a 100,003-byte input.
`test/erasure-coding.test.js` proves every k-subset for k=4/n=7 (35/35),
parity-only/even/odd/reversed subsets at k=10/n=20, and an end-to-end
flow: AES-256-GCM chunk envelope -> 20 shard directories -> 9 deleted +
1 corrupted -> envelope reconstructed -> fresh store decrypts the
original plaintext.

Placement/repair integration (`src/erasure-placement-service.js` +
`ReplicaCatalog.recordErasureSet/getErasureSet/listErasureSets`):

- `place()` encodes a ciphertext envelope and stores the n shards one per
  node and one per failure domain (ranked by `planReplicas`, with fallback
  to further domains when a target rejects). Fewer than n eligible failure
  domains fails closed before storing anything. The catalog persists the
  set (k/n/shardBytes/digests/node/domain per shard, status
  `erasure-confirmed`/`under-placed`) and itself enforces one shard per
  index, node, and failure domain, including on load of a tampered file.
- `repair()` fetches and digest-checks every catalog shard, treats
  unreachable/corrupt shards as missing, and—with at least k valid
  survivors—reconstructs, re-encodes, verifies each rebuilt shard digest
  against the catalog, and stores missing indexes on fresh nodes in unused
  failure domains (previous holders rank last). Below k valid shards it
  fails closed and stores nothing. `recover()` reconstructs the envelope
  from any k valid shards.
- Transport is injected (`storeShard`/`fetchShard` callbacks); the live-peer
  transport is `src/erasure-wire.js` (below). Catalog records are claims,
  not proof of continued availability; repair discovers loss by probing.

Wire integration (`src/erasure-wire.js`, `ReplicationCoordinator.erasureWire()`):

- Each shard travels as a deterministic opaque blob
  (`REAC1|ZES1|chunkId|index|k|n|shardBytes|shard data`, 48-byte overhead)
  over the existing `STORE_CHUNK`/`GET_CHUNK` frames — no new frame types.
  Stores go through `ReplicationCoordinator.replicate(replicaCount=1)`, so
  signed receipts, capacity/fair-use rejection with fallback to other
  failure domains, the per-peer abuse guard and holder storage quota all
  apply per shard; fetches go through `PeerStorageService.fetchChunk` and
  are header- and digest-checked against the catalog record (which now
  carries the shard blob's content address, `blobId`; legacy records
  without it still load but cannot be fetched over the wire).
- Fair-share quota is charged cumulatively: committed shard-blob bytes are
  added to `personalStoredBytes`, so the owner pays the full ~2x erasure
  overhead against quota, not one shard at a time.
- Revocation: a holder whose operator wires a `ContentRevocationRegistry`
  into `PeerStorageService` refuses to store (new `STORE_REJECTED` code
  `CONTENT_REVOKED`) or serve a chunk whose id is revoked, including any
  shard blob whose header names a revoked parent chunk. Default is
  unchanged (no registry = no storage-layer enforcement). The header
  reveals chunkId/index/k/n to the holder; shard data is ciphertext.
- `test/erasure-wire.test.js` proves it live over loopback TCP with 31
  holder nodes (real identities, transports, on-disk stores): place
  k=10/n=20 with one quota-full holder rejected (19/20, catalog
  `under-placed`), repair to 20/20, kill 9 holders + delete 1 shard,
  reconstruct byte-identical from the remaining 10, repair all 10 onto
  spare domains with identical digests, then a trusted signed revocation
  on 11 holders makes recovery fail closed at 9 valid shards and new
  shard stores are refused `CONTENT_REVOKED`. A second live test shows a
  fair-share quota of exactly 12 shard blobs places exactly 12 shards.
  This is loopback evidence, not a public-network durability guarantee:
  no NAT traversal, no public bootstrap, holders are cooperative.
- `test/erasure-placement-service.test.js` proves end to end: 20 shards in
  20 domains, catalog restart, 9 holders killed + 1 shard corrupted,
  recovery from the remaining 10, repair of all 10 onto fresh domains with
  byte-identical digests, plus fail-closed placement/repair and catalog
  tamper rejection.
