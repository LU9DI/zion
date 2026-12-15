# Transactional voucher admission store (opt-in, default off)

Scope: same host / shared filesystem, loopback/cooperative evidence only.
`docs/VOUCHER_STORE_ADMISSION.md` left one named blocker: redemption was
atomic only in-process, so two coordinator processes sharing one deployment
could both redeem the same voucher (double lease/quota), and a restart
forgot every nullifier (replay after restart). This slice closes that
blocker for the nullifier+lease issuance step only.

`VoucherStoreAdmission` gains an opt-in `admissionStoreDir`. Without it,
behavior is byte-for-byte the previous in-memory model. With it (and
`enabled: true`), redemption runs as a cross-process transaction in
`src/voucher-admission-store.js`:

- A lock file (`.admission.lock`, atomic `open(wx)`, owner
  `{pid, token, createdAt}`) serializes the whole check-and-commit:
  reload state, re-check `already-admitted` and `replay` against the fresh
  on-disk state, then persist nullifier+lease together. A live owner is
  never stolen from; waiters poll up to `admissionLockWaitMs`
  (default 10 s) and then fail closed with `admission-store-busy`,
  burning nothing. A crashed owner is reclaimed only when its pid is dead
  (`ESRCH`) past a grace period, via atomic rename-to-quarantine — the
  same semantics as the catalog/chunk-lease locks. Pid reuse therefore
  fails closed (busy), never unsafe.
- State (`admission.json`, schema v1: nullifier list + lease records
  `{leaseId, subjectNodeId, failureDomain, quotaBytes, issuedAt,
  expiresAt}`) is written tmp + fsync + atomic rename + dir fsync; the
  rename is the commit point. In-memory state is mutated only after the
  commit lands, so a failed write rejects with
  `admission-store-unavailable` and does not burn the voucher. A corrupt,
  oversized, schema-invalid, or symlinked state/lock file fails closed
  and is never overwritten or followed.
- `isAdmitted` / `leaseOf` / `electCoordinator` / `place` / `repair`
  re-read the store first, so a lease redeemed by another process (or
  before a restart) is visible; disk is authoritative for lease
  existence/quota/expiry/domain, while local accounting
  (`usedBytes`/`creditedBytes`/`shards`, manifests, repair attempts)
  stays in-process and is preserved across re-reads. A store read failure
  fails closed (`isAdmitted` false, `leaseOf` null, mutations rejected).
- Disabled instances never touch the directory.

Not claimed: multi-host/NFS locking, wire binding of the redemption proof
to the peer handshake, persistence of quota accounting/manifests/credits,
issuer governance, public-network or Sybil resistance, mTLS defaults
(unchanged, still opt-in), relay/bootstrap changes.

## Criteria registered before implementation

Tests: `test/voucher-admission-store.test.js`.

- T1: 8 OS processes redeem the same voucher concurrently against one
  store dir: exactly 1 succeeds, the other 7 reject
  (`replay`/`already-admitted`), and the on-disk state holds exactly
  1 nullifier and 1 lease.
- T2: 8 processes redeem distinct vouchers/subjects concurrently: all 8
  succeed, and a fresh instance sees all 8 admitted with correct quota.
- T3: Restart durability: after redemption, a fresh instance on the same
  dir rejects replay of the same voucher and reports the lease intact;
  once that lease has expired, a new voucher for the same subject redeems
  (expired on-disk lease does not block), and the old nullifier stays
  burned.
- T4: Corrupt state file → redemption rejects
  `admission-store-unavailable`, file bytes unchanged, no lease granted;
  symlinked state file → same fail-closed, target untouched.
- T5: Lock held by a live pid → redemption rejects
  `admission-store-busy` within the wait budget and the voucher is not
  burned (it redeems after the lock is released); a lock left by a dead
  pid is reclaimed and redemption succeeds.
- T6: No `admissionStoreDir` → previous in-memory behavior unchanged
  (existing suite green); disabled instance with a store dir creates no
  directory/files and rejects `disabled`; disabled over a populated store
  exposes no admission, lease, or coordinator from disk.
- T7: A lock holder killed with SIGKILL mid-transaction commits nothing;
  its lock is reclaimed (dead pid past grace) and the voucher then
  redeems exactly once, with replay rejected.
