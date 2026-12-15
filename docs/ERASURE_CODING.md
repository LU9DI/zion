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

Not yet wired into placement/repair: `ReplicationCoordinator` still
places full replicas. Integrating shard placement (distinct failure
domains per shard), repair-by-reconstruction, and catalog metadata for
shard sets is the follow-up; until then this is a proven primitive, not a
network durability guarantee.
