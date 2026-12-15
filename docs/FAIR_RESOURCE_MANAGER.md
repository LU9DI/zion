# Zion Fair Resource & Abuse Prevention — architecture + pre-fixed simulation thresholds

Status: experimental, opt-in, local-only. Written and committed BEFORE
implementing/running the simulation below. Defaults elsewhere are the
control: nothing in `FairSharePolicy`, `PeerAbuseGuard`,
`AdaptiveStorageCapacity`, `AdaptiveBandwidthPolicy`, `PeerReputation`
or `ContentSafetyLayer` changes behaviour; the new manager composes
them. No AI classifier, no central authority, no downloads, no
push/merge/deploy in this block.

## What already exists (composed, not duplicated)

- `FairSharePolicy`: personal quota = min(cap, verifiedContribution *
  ratio), daily/concurrency reservation gate. The manager keeps one
  per user and feeds it only locally verified replica credit.
- `PeerAbuseGuard` / `PersistentPeerAbuseGuard`: per-peer daily
  byte/request/concurrency admission at a storage node.
- `AdaptiveStorageCapacity`: capacity ceiling that never evicts.
- `AdaptiveBandwidthPolicy`: upload/download ceilings from telemetry.
- `PeerReputation`: verified-receipt/audit reputation signal.
- `ContentSafetyLayer`: deterministic pre-encryption screening
  (incl. opt-in container-interior scan), quarantine, revocation.
- `storage-challenge`: Merkle proof-of-possession challenges.

## New layer: `src/fair-resource-manager.js` (opt-in)

### Capacity Manager
Reservations track reserved vs logically used bytes per user.
Reservation follows real use: unused headroom is reclaimable, and a
reservation idle for `idleTtlMs` (default 7 days) is trimmed back to
used bytes by `sweepIdle()` — capacity is recovered and redistributed
without deleting any file (used bytes are never trimmed).

### FairShare Engine (pure allocation, order-independent)
`allocateFairShare(users, capacityBytes, options)` allocates by
demand, verified contribution, reliability and bandwidth, never by
arrival order (permuted input => identical output):
1. Base quota first: every user gets min(demand, baseQuotaBytes);
   newcomers share a capped base pool (`newcomerBasePoolFraction` of
   capacity) so splitting into N Sybil identities cannot multiply the
   aggregate base, while a single newcomer still gets the full base.
2. Remaining capacity by weighted max-min fair share, weight from
   verified contribution + reliability + bandwidth, capped at demand.
3. Anti-monopoly: under contention (>1 demanding user) no user
   exceeds `maxShareWhenContended` (default 50%) of capacity, however
   large the demand; a lone user may use the whole capacity.

### Abuse Prevention (proportional, transparent, contestable)
- Token-bucket rate limits per user for upload/download/replication;
  refill scales with trust tier (newcomer base rate is usable, not
  zero; verified contribution raises it; proven abuse lowers it).
  Decisions return `retryAfterMs` and reasons.
- Classification from measured evidence only, four classes:
  `legitimate-intense` (high use + verified contribution/reliability,
  clean safety, low duplication) => no penalty;
  `inefficient` (duplicate/padding ratio or idle reservation high, no
  malice evidence) => dedup accounting + reservation trim + notice,
  no suspension;
  `abusive` (repeated rate-limit violations, duplicate farming,
  quota-evasion attempts) => rate and allocation-weight reduction;
  `malicious-proven` (blocklist/revoked safety hit, forged/failed
  proof-of-possession after credit) => new uploads suspended,
  existing files preserved, stake/governance referral flagged.
  Every decision carries its evidence metrics; `appeal()` re-runs
  classification with corrected evidence and restores measures when
  the evidence no longer supports them. Reputation is a bounded score
  that decays toward neutral; newcomers start neutral, never negative.
- Anti-Sybil cost: base quota is small and pool-capped (above);
  quota growth requires verified replicas of *other* users' content,
  proof-of-possession passes and account age — identities alone buy
  nothing beyond the shared base pool.

### Anti-farm content registry (integrated with Content Safety)
Uploading filler to occupy space or farm credit must not work:
- Content is screened by `ContentSafetyLayer` first; quarantine/reject
  is not registered and earns nothing.
- Chunk-level deduplication (SHA-256 per chunk): a repeated chunk is
  stored and counted once globally. Re-uploading the same file counts
  logical quota once per owner and adds zero stored bytes.
- Quota counts logical use (unique content per owner), while physical
  storage counts unique chunks once.
- Near-duplicates/padding (normalized-content match after stripping
  trailing padding, or >=90% already-known chunks, or a file that is
  mostly one repeated chunk) create no new reservation beyond truly
  new unique bytes and earn no credit.
- Credit only for a verified replica the network still needs
  (current replicas < target), of another user's content, with a
  passing random proof-of-possession audit (`storage-challenge`
  Merkle samples). Own-content replicas, over-replication and
  duplicate content earn zero. A failed audit revokes that replica's
  credit. A legitimate small unique file is admitted normally.

## Pre-fixed simulation thresholds (pass iff all)

Allocation (capacity 100 MB abstract bytes; 1 monopolizer demanding
90% with zero contribution, 1 legitimate-intense demanding 30% with
high verified contribution + 0.99 reliability, 7 regulars demanding
10% each, 1 newcomer demanding 5%):
- monopolizer allocation <= 50% of capacity;
- legitimate-intense allocation >= 95% of its demand (not penalized);
- newcomer allocation >= min(demand, baseQuotaBytes);
- sum of allocations <= capacity; permuted input => identical output;
- 100 Sybil newcomers aggregate base allocation <= newcomer base pool
  cap, while 1 newcomer alone receives the full base quota.

Capacity: reserve 40% of capacity, use 10%, idle past 7 days =>
sweep frees >= 99% of the unused reservation, used bytes preserved,
and another user can then reserve the freed capacity. Before 7 days
idle, sweep frees 0.

Rate limits/classification: newcomer can burst its base bucket and is
then throttled with retryAfterMs > 0; a legitimate-intense user moves
the same volume unthrottled; the four archetypes classify as above
with proportional measures; appeal with corrected evidence restores
an abusive classification's rate.

Anti-farm (chunk size 1 KiB in simulation):
- 1000 copies of the same file by the same owner: stored bytes = 1x
  file unique bytes, logical quota = 1x, extra credit = 0;
- 100 padding variants (trailing zeros / repeated chunk appended):
  additional stored bytes <= 5% of the original, credit = 0, no new
  reservation beyond new unique bytes;
- replica of own file: credit 0; replica of another's file that the
  network needs + PoP pass: credit = unique bytes; over-replicated
  (already at target): credit 0; PoP failure: credit revoked to 0;
- legitimate small unique file: admitted, stored = logical = size,
  quota counts it once; safety-quarantined content: not registered,
  stored/logical/credit all 0 for it.

Regression: fair-share, peer-reputation, adaptive bandwidth/capacity,
content-admission, content-safety (incl. interior), storage-challenge
tests unchanged; `npm run check` OK.

Residuals pre-declared: in-memory simulation-grade state (persistence
is the existing guards'/stores' job); identity uniqueness is not
proven (Sybil cost is economic, not absolute); near-duplicate
detection is chunk/normalization based, not semantic; credit values
are local accounting, not a global ledger or token.

## Measured verdicts (Node v24.22.1, simulation in test/fair-resource-manager.test.js)

- Allocation PASS: legit=30.00MB (100% of demand), mono=4.71MB
  (<=50MB cap; zero contribution also loses the weighted split),
  reg0-6=9.04MB each, newcomer=2.00MB (full base), sum=100MB;
  permuted input identical; lone user gets full 90MB demand.
- Sybil PASS: 100 newcomers aggregate base=10MB = alloc=10MB
  (pool cap), 0.100MB per identity; single newcomer gets full 2MB base.
- Capacity PASS: idle 8 days sweep freed 40MB/40MB unused reservation,
  0 freed at 6 days; trim never below logical use, stored file
  preserved, freed capacity reservable by another user.
- Abuse PASS: newcomer bursts 1MB base bucket, then throttled with
  retryAfterMs>0, refills at base rate; legitimate-intense (real
  credit+use) classifies as such with 4x rate and moves 3MB
  unthrottled; inefficient/abusive/malicious-proven archetypes 4/4
  with proportional measures and existing files always preserved;
  appeal with corrected evidence restores rate; reputation starts
  neutral and decays toward neutral (30d half-life). A neutral
  `regular` class exists between newcomer and legitimate-intense.
- Anti-farm PASS (separate numbers): 1000 copies of a 65536B file =>
  stored=65536B (1x), logical=65536B (1x), extra stored/logical/
  credit all 0. 100 padding variants (zero-padding + repeated
  chunks) => added stored=0B (0.00%), nearDuplicate=100/100,
  credit=0, no new reservation. Repeated-chunk filler 64KiB stores
  <=1KiB unique. Credit: own replica 0, no-proof 0, needed+proof
  replica of another's file = 65536B unique, duplicate replica 0,
  over-replicated 0, PoP audit pass keeps credit, PoP failure
  revokes 65536B and classifies host malicious-proven; quota returns
  to base after revocation. Legit small unique file admitted with
  stored=logical=size; safety-quarantined disguised executable not
  registered (stored/logical/credit 0); blocklisted content =>
  malicious-proven and new uploads suspended.
- Regression: 77/77 across fair-resource, fair-share, peer-reputation,
  adaptive bandwidth/capacity, content-admission, storage-challenge,
  content-safety + interior. Commit 3afa4d2.
- Residuals as pre-declared. Next: persistence wiring (existing
  guards/stores), node transport integration of rate buckets, and
  replica-need signal from the replication coordinator.

Quota drift audit: `auditQuotaDrift()` is read-only — it recomputes owned logical bytes, replica-backed credit and chunk-table stored bytes from the registry and reports `logical-mismatch`, `credit-mismatch`, `stored-mismatch`, `reserved-over-capacity` and `over-quota` (e.g. after credit revocation shrinks a quota below current use). It never mints/removes credit or deletes files; reconciliation stays an operator decision on top of the report.
