# Replication receipt / reputation tombstone seeds (opt-in, default-off)

`src/replication-receipts.js` and `src/peer-reputation.js` accept an
optional `revokedNodeIds` seed; absent or `null` keeps previous behavior
exactly. The seed is an array snapshot or a live `Set` of SHA-256 node ids
(re-read and re-validated on every use, so hosts can revoke/unrevoke at
runtime), at most 4096 entries. A malformed seed fails closed:
verification returns `invalid-verification-options`, constructors throw,
and a live seed turned malformed refuses acceptance / counts nothing.

- `verifyStoreReceipt(message, request, { revokedNodeIds })` — a listed
  signer is refused with `node-revoked` even with a valid signature
  (`ZionClient.verify` already forwards options here).
- `ReplicaReceiptTracker({ revokedNodeIds })` — `register` throws
  `node-revoked` for a tombstoned target; `accept` refuses a tombstoned
  signer without consuming the pending request, so lifting the seed
  within the request window can still accept it. Receipts accepted
  before revocation stop counting in `confirmedNodeIds` /
  `confirmedCount` / `isFullyReplicated` while listed (entries kept;
  lifting the seed restores them), so a revoked replica no longer
  satisfies a replication quorum.
- `PeerReputation({ revokedNodeIds })` — `recordReceipt` and
  `recordAuditOutcome` refuse tombstoned nodes, and `score`/`summary`
  stop counting their prior events while listed (kept; lift restores).

No seed source, persistence, or distribution is defined here; the host
supplies and refreshes the list, as with the other tombstone seeds. A
receipt remains an acknowledgement, not proof of durable storage.
