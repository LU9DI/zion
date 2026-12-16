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
to the peer handshake, who the initial issuers should be (operator
governance decision; per-issuer policy enforcement followed in schema
v4, below), public-network or Sybil resistance, mTLS defaults
(unchanged, still opt-in), relay/bootstrap changes.

## Persistent quota accounting (schema v2)

The same store now also persists quota accounting transactionally:
`usedBytes`/`creditedBytes` per lease and the credited-sample key set.
Schema v1 files are read (accounting defaults to 0) and migrated to v2
on the next commit; corrupt accounting (e.g. `usedBytes > quotaBytes`,
duplicate/invalid sample keys) fails closed and is never overwritten.
`place` charges quota in a locked transaction against fresh on-disk
accounting after shards are stored — if a peer process spent the quota
meanwhile, or the store is busy/unavailable, the stored shards are
rolled back, nothing is charged, and no manifest is recorded. Sample
credit commits the sample key and the `creditedBytes` increment
together, so a sample credits exactly once across processes/restarts;
a store failure grants no credit. (Manifest persistence followed in schema v3, below.)

Criteria (tests: `test/voucher-quota-accounting-store.test.js`):
Q1 usedBytes survives restart and still bounds quota; Q2 a peer
instance sees spent quota and its over-quota place charges nothing;
Q3 sample credit persists with the key recorded once and re-probe
crediting 0; Q4 v1→current migration on write and corrupt accounting
failing closed byte-unchanged; Q5 busy store during the place charge
rolls back shards, charges nothing, records no manifest.

## Persistent manifests (schema v3)

The store now also persists manifests/shard placement records
(`manifests`: owner, k/n, lengths, original digest, epoch, and per-shard
index/node/failure-domain/digest/segment digests). Schema v1/v2 files
are read (manifests default empty) and migrated to the current schema on the next
commit; a manifest that is not internally consistent (id ≠ original
digest, wrong erasure geometry, duplicate index/node/failure domain,
wrong segment-digest count) fails closed and is never overwritten.
`place` commits the manifest and the quota charge in one locked
transaction — a peer that placed the same content meanwhile yields
`manifest-exists` with no charge, and its referenced shards are never
deleted by the loser's rollback (busy/unavailable likewise leaves
stored shards as unreferenced orphans rather than risk deleting a
referenced shard). `repair` commits the holder swap in one transaction
only if the on-disk records still match the probed ones, else
`manifest-changed`/busy/unavailable keeps the old records
authoritative. `manifest`/`recover`/`verifyHolderSample`/`repair`
re-read the store first, so a restarted instance can recover,
sample-probe, and repair manifests it never saw placed; holder lease
shard lists are rebuilt from persisted manifests. A disabled instance
exposes no manifest from disk. Repair attempt rate-limiting stays
in-process.

Criteria (tests: `test/voucher-manifest-store.test.js`):
M1 manifest survives restart; restarted instance recovers
byte-identical, sample-probes with credit, disabled exposes nothing;
M2 peer instance sees the manifest and duplicate place charges
nothing; M3 repair after restart commits the holder swap (epoch,
20 nodes/domains) and a third instance sees it and recovers;
M4 corrupt persisted manifest fails closed byte-unchanged;
M5 v2→current migration on write; M6 busy store during place/repair
commit records nothing on disk and a later repair succeeds.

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

## Per-issuer policy (schema v4)

A compromised or over-issuing trusted issuer could previously mint
unbounded leases/quota: the allowlist was all-or-nothing. Leases now
record `issuerNodeId` (schema v4; v1–v3 files read with unattributed
`null` and migrate on write; corrupt attribution fails closed
byte-unchanged), and each allowlist entry may carry an opt-in operator
policy — no policy fields means previous behavior:

- `maxActiveLeases` / `maxAggregateQuotaBytes`: caps over the issuer's
  active (latest-per-subject, unexpired) leases, checked against fresh
  state inside the store transaction (or in-process without a store),
  so peer processes/restarts cannot race past them. Rejection burns
  nothing. An active unattributed pre-v4 lease makes a cap unprovable
  and fails closed (`issuer-policy-unattributed-leases`) until it
  expires; it is never silently attributed.
- `maxVoucherQuotaBytes`: per-lease quota ceiling for this issuer.
- `notBefore` / `notAfter`: trust window binding both voucher issuance
  and redemption, so rotation is overlapping windows and revocation
  (`notAfter`) also blocks stockpiled vouchers.
- Unknown policy fields, invalid values, and duplicate issuer entries
  are construction errors: a mistyped cap must not silently mean no cap,
  and a duplicate must not silently replace a policy.

This is enforcement machinery only: who the initial issuers are, and
what caps/windows they get, remains an operator governance decision.
Not claimed: distributed issuer governance/consensus, wire binding,
public-network or Sybil resistance beyond these local caps.

Criteria (tests: `test/voucher-issuer-policy.test.js`), registered
before implementation: G1 active-lease/aggregate caps reject without
burning the voucher or mutating state, expiry frees capacity; G2
per-voucher cap and trust window bind issuance and redemption; G3 caps
hold across instances/restart via v4 attribution, legacy unattributed
leases fail closed under a cap and migrate to `null` without one,
corrupt attribution fails closed byte-unchanged; G4 invalid/duplicate
policy is a construction error, no policy keeps previous behavior; G5
issuers are capped independently.

## Persistent repair-attempt rate limiting (schema v5)

Repair attempt rate-limiting was the last in-process-only piece: a
restart or a peer coordinator process reset the per-manifest window, so
repair storms could multiply probe/store traffic by process count.
Schema v5 persists `repairAttempts` (manifestId -> claim timestamps;
v1–v4 files read with none and migrate on write; corrupt attempts —
bad manifest id, non-integer/negative/decreasing timestamps, oversized
lists — fail closed byte-unchanged). With the store, `repair` claims
its attempt in one locked transaction against fresh on-disk state
before any probing: at/over `repairMaxPerWindow` inside
`repairWindowMs` rejects `repair-rate-limited` and mutates nothing; a
busy/unavailable store rejects without consuming an attempt. A claimed
attempt counts whether the repair then succeeds, finds the set
complete, or fails — probing every holder is the work being limited —
in both store and in-memory modes (previously only successful repairs
counted in-process). Instances sharing one store must share the repair
window/max configuration; the claim prunes that manifest's expired
timestamps under the claiming instance's window. Not claimed:
multi-host coordination, fairness between manifests/coordinators, or
public-network repair-storm resistance.

Criteria (tests: `test/voucher-repair-rate-limit-store.test.js`),
registered before implementation: R1 attempt survives restart — a
restarted instance is rate-limited and changes no manifest records;
R2 two instances repairing concurrently with max 1: exactly one
proceeds, the other is rate-limited before probing; R3 window expiry
frees capacity and a later repair succeeds; R4 corrupt persisted
attempts fail closed byte-unchanged, and a v4 file migrates to v5 on
write; R5 busy store during the claim rejects
`admission-store-busy`, consumes no attempt, and repair succeeds after
the lock clears; R6 a claimed attempt that finds the erasure set
complete still counts toward the window.

## Persistent subject revocation (schema v6)

Schema v6 persists `revokedSubjects` (operator-revoked nodeIds;
v1–v5 files read with none and migrate on write; duplicate/invalid
entries fail closed byte-unchanged). `revokeSubject` /
`reinstateSubject` commit in one locked transaction against fresh
on-disk state, so a revocation by one process binds redemption,
renewal, placement, coordinator election, shard targeting, and
repair-holder accounting in every process sharing the store, and
survives restart; a busy/unavailable store rejects without changing
the revoked set. Semantics and criteria V1–V6:
`docs/VOUCHER_STORE_ADMISSION.md`. Not claimed: revocation
distribution/gossip between hosts, or any peer-triggered revocation.

## Persistent issuer revocation (schema v7)

Schema v7 persists `revokedIssuers` (operator-revoked issuer nodeIds;
v1–v6 files read with none and migrate on write; duplicate/invalid
entries fail closed byte-unchanged). `revokeIssuer` /
`reinstateIssuer` commit in one locked transaction against fresh
on-disk state, and redemption/renewal re-checks the set inside the
same transaction that would burn the nullifier, so a revocation by
one process binds every process sharing the store and survives
restart; a busy/unavailable store rejects without changing the set.
Existing leases are untouched. Semantics and criteria I1–I3:
`docs/VOUCHER_STORE_ADMISSION.md`. Not claimed: revocation
distribution/gossip between hosts, or any peer-triggered revocation.
