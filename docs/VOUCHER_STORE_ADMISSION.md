# Voucher store admission (opt-in, default off)

`src/voucher-store-admission.js` binds voucher admission to erasure
durability/repair. It defaults to disabled; a disabled instance rejects
every mutation and changes no existing behavior. Enabled with an empty
issuer allowlist fails closed. Wire redemption is opt-in on both ends of
`PeerTransport` (below) and changes nothing when not configured.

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

- **Wire binding to the peer handshake** (opt-in, default off):
  `PeerTransport({ storeVoucherRedemption: { voucher, requestedBytes?,
  failureDomain? } })` presents the voucher in the genesis
  `ZION_HANDSHAKE_ACK` with a proof whose challenge is derived from
  `(networkId, proverNonce, verifierNonce, channelBinding, subjectNodeId,
  voucherId)` (`handshakeRedemptionChallenge` /
  `createHandshakeRedemptionProof`). The verifier side opts in with
  `storeVoucherAdmission: <VoucherStoreAdmission>` and redeems via
  `redeemFromHandshake`, deriving the challenge from its own session —
  never from presenter-supplied fields — and requiring the handshake peer
  to be the voucher subject. A captured proof therefore cannot redeem on
  another session, network, or TLS channel. An invalid presentation fails
  closed (socket destroyed, no lease, voucher not burned); reconnecting
  with an already-active lease is idempotent. No lease receipt is sent
  back yet, and mTLS remains non-default.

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
- Wire binding (`test/voucher-handshake-binding.test.js`): changing
  network, either nonce, or channel binding, or presenting as a peer that
  is not the voucher subject, rejects 100% with identical `stateDigest()`;
  the genuine proof then redeems exactly once. Loopback: ACK presentation
  mints one lease with the presented quota/failure domain, reconnect is
  idempotent, untrusted-issuer presentation destroys the socket with no
  lease; options require genesis + own-subject voucher.

## Limitations

In-process/loopback evidence only — not a public-network, Sybil-proof, or
launch-readiness claim. Wire redemption is opt-in and genesis-handshake
only, with no lease receipt/renewal message yet (nullifier+lease issuance,
quota accounting, and manifests/shard placement records persist only
with opt-in `admissionStoreDir`, same host, schema v4), no mTLS change
(still not default), no relay or bootstrap change. Next blockers: lease
receipt/renewal over the wire and the operator decision of who the
initial issuers are and what policy they get (enforcement machinery
exists; the governance choice does not).
