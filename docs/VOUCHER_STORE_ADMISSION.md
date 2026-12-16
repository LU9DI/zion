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
  with an already-active lease is idempotent, and mTLS remains
  non-default.
- **Lease receipt** (opt-in, default off): a presenter that sets
  `storeVoucherRedemption.requestLeaseReceipt: true` and supplies
  `onStoreLeaseReceipt` receives one `ZION_STORE_LEASE_RECEIPT` frame
  after authentication, carrying the minted (or already-held) lease
  `{leaseId, subjectNodeId, verifierNodeId, issuerNodeId, failureDomain,
  quotaBytes, issuedAt, expiresAt}` bound to the same session
  `(networkId, subjectNonce, verifierNonce, channelBinding)`
  (`createLeaseReceipt` / `validateLeaseReceipt`). The subject accepts
  it only on that authenticated session, once, from the bound peer, for
  itself, unexpired, and never above the presented voucher's quota
  ceiling; anything else destroys the socket. A presenter that does not
  request a receipt is sent none (previous wire behavior). The receipt
  is session-bound evidence for planning renewal — not a transferable
  credential, not proof of durable storage.
- **Lease renewal** (opt-in, default off): a presenter that sets
  `storeVoucherRedemption.renewLease: true` presents a *new* voucher in
  the ACK; with an active lease the verifier consumes it and mints a
  replacement lease (new leaseId/issuer/quota) expiring at
  `min(voucher.expiresAt, oldExpiresAt + leaseTtlMs)`, carrying
  used/credited bytes and shard placement over, so renewal before
  expiry has no admission gap. Without the flag, reconnect stays
  idempotent (`already-admitted`, voucher unburned). The presenter must
  swap in a fresh voucher after a renewal: re-presenting the consumed
  one is `replay` and fails closed, like any consumed voucher.

- **Subject revocation** (operator-local, no wire message): the issuer
  trust window only stops *new* redemptions; an already-admitted
  compromised/abusive subject kept its lease until expiry.
  `revokeSubject(nodeId)` / `reinstateSubject(nodeId)` are local
  operator calls on the admission instance (never peer-triggered).
  A revoked subject is not admitted, cannot place, is never a shard
  target or repair coordinator, earns no sample credit, and its
  redemption/renewal/reconnect presentation rejects `subject-revoked`
  with the voucher unburned (so a stockpiled voucher cannot bypass
  revocation, and wire presentation fails closed like any invalid
  presentation). Repair treats a revoked holder's shards as missing
  and replaces them on admitted spares; `recover` may still use its
  digest-verified bytes (content addressing, not trust). The lease
  record and accounting are preserved: reinstatement restores
  admission while the lease is unexpired. Per-issuer caps count only
  non-revoked active leases (revocation frees capacity; caps still
  bind at redemption only). With `admissionStoreDir` the revoked set
  persists transactionally (schema v6, `docs/voucher-admission-store.md`);
  without it, revocation is in-process only. Who gets revoked remains
  an operator decision; no revocation gossip/distribution is claimed.

- **Issuer revocation** (operator-local, no wire message): the trust
  window (`notAfter`) is scheduled in config; a compromised issuer key
  needs incident response without a config edit/restart.
  `revokeIssuer(nodeId)` / `reinstateIssuer(nodeId)` are local operator
  calls; revoking an issuer that is not in the pinned allowlist rejects
  `unknown-issuer` (typo protection, no mutation), while reinstating a
  persisted revocation works even after the issuer leaves the config.
  While revoked, every fresh redemption and renewal presenting that
  issuer's voucher rejects `issuer-revoked` with the voucher unburned
  (checked against fresh on-disk state inside the store transaction).
  Existing leases minted by the issuer keep admission until expiry —
  revocation stops new trust, it does not mass-evict subjects; the
  operator revokes individual subjects for that — but they cannot
  renew with the revoked issuer (renewal via another trusted issuer
  still works). Reinstatement restores redemption of the same unburned
  voucher. With `admissionStoreDir` the set persists transactionally
  (schema v7); without it, in-process only. No distribution claimed.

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
- Lease renewal (`test/voucher-lease-renewal-wire.test.js`), criteria
  registered before implementation: R1 wire renewal with a fresh
  voucher extends expiry past the old lease (stacked from old expiry,
  capped by voucher expiry), receipt shows the new leaseId/expiry, and
  used/credited accounting carries over; R2 without `renewLease` the
  same presentation is idempotent and burns nothing; R3 renewal that
  would not extend, shrink quota below usedBytes, or replay a consumed
  voucher is rejected with the voucher unburned (replay: still consumed
  exactly once) and no state change; R4 persisted renewal survives
  restart (new instance reads the renewed lease, replay still
  rejected); R5 per-issuer caps count the replacement once, not
  old+new; R6 non-boolean `renewLease` is a construction/wire error.
- Lease receipt (`test/voucher-lease-receipt-wire.test.js`), criteria
  registered before implementation: L1 loopback receipt matches the
  minted lease exactly once; L2 reconnect receipts the same leaseId, no
  second lease; L3 every binding/field mutation (network, nonces,
  channel, subject, verifier, quota ceiling, expiry, extra field)
  rejected by `validateLeaseReceipt`; L4 receipt options require
  redemption + callback together; L5 a second receipt on one session
  destroys the socket with the callback fired once; no request → no
  receipt sent.

- Subject revocation (`test/voucher-subject-revocation.test.js`),
  criteria registered before implementation: V1 revoking an active
  subject ends admission/placement/coordinator eligibility at once;
  fresh, renewal, and reconnect presentations reject
  `subject-revoked` unburned, and the same voucher works after
  reinstatement; repeat/invalid/disabled revocation mutates nothing.
  V2 revocation persists across restart and is visible to a second
  instance on the same store (schema v6); corrupt revoked set fails
  closed byte-unchanged; a v5 file migrates. V3 revocation frees
  per-issuer capacity for another subject. V4 repair replaces exactly
  a revoked holder's shards onto admitted spares, revoked holders
  earn no credit, recovery stays byte-identical. V5 wire presentation
  by a revoked subject fails closed with no lease/receipt; after
  reinstatement the same presentation is admitted. V6 reinstatement
  after lease expiry does not resurrect admission.

## Limitations

In-process/loopback evidence only — not a public-network, Sybil-proof, or
launch-readiness claim. Wire redemption is opt-in and genesis-handshake
only; the lease receipt and lease renewal are opt-in (renewal consumes
a fresh voucher; no free extension) (nullifier+lease issuance, quota
accounting, manifests/shard placement records, and repair-attempt windows persist only with opt-in
`admissionStoreDir`, same host, schema v7), no mTLS change (still not
default), no relay or bootstrap change. Next blocker: the operator
decision of who the initial issuers are and what policy they get (enforcement machinery
exists; the governance choice does not).
