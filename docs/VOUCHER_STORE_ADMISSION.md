# Voucher store admission (opt-in, default off)

`src/voucher-store-admission.js` binds voucher admission to erasure
durability/repair. It is **not wired into any transport** and defaults to
disabled; a disabled instance rejects every mutation and changes no
existing behavior. Enabled with an empty issuer allowlist fails closed.

## Design

- **Voucher v2, scope `store`**: Ed25519-signed
  `{version, id, subjectNodeId, quotaBytes, scope, issuedAt, expiresAt,
  nonce, issuerNodeId}` under the domain prefix `zion/store-voucher/v2`.
  Issuers are an operator-configured allowlist of pinned
  `{nodeId, publicKeyPem}`; a voucher-carried key that differs from the
  pinned key is rejected. An entry may carry an opt-in operator policy
  (`maxActiveLeases`, `maxAggregateQuotaBytes`, `maxVoucherQuotaBytes`,
  `notBefore`/`notAfter` trust window for rotation/revocation), enforced
  transactionally per issuer (schema v4 lease attribution;
  `docs/voucher-admission-store.md`). No policy fields = previous
  behavior; who the issuers are remains an operator decision.
- **Atomic redemption** (synchronous, hence atomic in-process): schema,
  scope, expiry, allowlist, signature, subject-key binding,
  proof-of-possession of the subject key over a caller challenge, and
  quota are all validated before any state change; the nullifier
  `sha256(issuer, nonce, id)` is recorded before the lease is created.
  Rejections mutate nothing and do not burn the voucher. The lease is
  `{quotaBytes, usedBytes, creditedBytes, expiresAt, ttlMs, shards}`.
  With opt-in `admissionStoreDir`, nullifier+lease instead commit through
  the transactional admission store (`docs/voucher-admission-store.md`),
  closing cross-process double-redemption and restart replay on one host.
- **Quota**: placement charges logical bytes against the lease and is
  rejected above quota before storing anything. Holders earn credit only
  for hash-sampled bytes actually verified (one deterministic 256-byte
  segment per challenge, credited once per segment per holder); being
  assigned a shard earns nothing, and a replayed/stolen voucher earns
  nothing.
- **Placement/repair**: Reed-Solomon k=10/n=20, one shard per admitted
  peer and per failure domain (anti-affinity), deterministic hash order.
  Repair targets only admitted peers in domains unused by survivors, is
  rate-limited per manifest, and only the deterministic coordinator
  `min hash(manifestId, epoch, peerId)` may run it. Probing uses sampled
  segments, exactly k survivors are fetched, rebuilt shard digests and
  the store-ack digest are verified **before** the old holder's lease
  entry is revoked; failure rolls back new stores and keeps old records.

## Pre-registered criteria and evidence

`test/voucher-store-admission.test.js` (in-process model, injected/default
in-memory transport):

- Replay: 1000 redemptions of one voucher → exactly 1 lease, 0 double
  credit; same voucher under a Sybil identity → rejected, gain 0.
- Forged signature/quota, untrusted issuer, expired, wrong subject/proof,
  wrong scope, extra field, over-quota request → 100% rejected with
  identical `stateDigest()` before/after; the genuine voucher still
  redeems afterwards.
- Chaos: kill 10 of 20 holders → byte-identical reconstruction; kill 11
  → explicit `insufficient-valid-shards` (9 valid).
- Repair: kill 5 → back to 20 shards in 20 admitted domains, transferred
  bytes ≤ 1.2× the `(k + missing) × shardBytes` floor, every non-elected
  coordinator refused without mutation (≤ 1 coordinator).
- Disabled / no-issuer: fail closed, zero mutation; expired lease cannot
  place.

## Limitations

In-process/loopback evidence only — not a public-network, Sybil-proof, or
launch-readiness claim. No wire integration (nullifier+lease issuance,
quota accounting, and manifests/shard placement records persist only
with opt-in `admissionStoreDir`, same host, schema v4), no mTLS change
(still not default), no relay or bootstrap change. Next blockers: wire
binding of redemption proof to the peer handshake and the operator
decision of who the initial issuers are and what policy they get
(enforcement machinery exists; the governance choice does not).
