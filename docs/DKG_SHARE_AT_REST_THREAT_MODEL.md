# DKG share-at-rest threat model (issue #262, item 3)

Status: **implementation landed in `src/dkg-share.js` (Feldman VSS
DKG over RFC 3526 MODP-2048, proactive zero-constant refresh,
AES-256-GCM share-at-rest with metadata AAD, fail-closed stale-epoch
rejection, plaintext wipe via `withShareAtRest`; tests in
`test/dkg-share.test.js` with fresh locally generated material).
PQ residuals closed 2026-12-22 (breaking v2, no classical fallback):
announcements/commitments are dual-signed Ed25519+ML-DSA-65 in the
hybrid envelope (`zion-dkg-feldman-v2-dual-pq`; an Ed25519-only v1
announcement is a rejected downgrade, dealer ML-DSA/ML-KEM key ids
are pinnable per dealer), and share delivery is hybrid ephemeral
X25519 + ML-KEM-768 (`zion-dkg-share-delivery-v2-hybrid-mlkem768-
x25519`; HKDF-SHA-256 over ss_mlkem || ss_x25519, transcript-bound
info/AAD, dealer dual-signed; stale epoch/wrong context/recipient
binding are rejected before any decapsulation, tampered KEM
ciphertext fails AEAD), and qualified-set agreement attestations
(merged in #267 as Ed25519-only) are dual-signed in the same envelope
(`zion-dkg-qualified-set-v2-dual-pq`) with mandatory per-participant
nodeId + ML-DSA/ML-KEM hybrid pins; v1/stripped/substituted-PQ
attestations never count toward quorum. Classical-only
dealer/recipient/attester identities are refused at construction.
Item 3 is still NOT closed for the historical material**: the 3 old
seeds remain absent, no stale-share test against them can run, and
declaring that loss + pre-declaring a new round (manifest + hash) is
an operator decision. No seeds were invented. Residuals: the Feldman
group itself is classical MODP-2048 discrete log, so commitments are
not post-quantum (VSS group migration is a separate slice); gossip
transport for announcements/deliveries/attestations remains the
caller's problem (authentication, quorum and equivocation rules are
in `src/dkg-share.js`); polynomial coefficients
exist transiently as BigInts, which JS cannot zeroize; threshold-many
old shares still reconstruct the same secret after refresh, so stale
shares remain live secrets until destroyed. No side-channel/FIPS
claim.

## What is missing (blocking evidence)

- The 3 old DKG seeds/shares referenced by the follow-up are **absent
  locally**; they were not available to this change, so no stale-share
  test against real old material could run.
- (Resolved for fresh material by `src/dkg-share.js`; see status
  above. The historical-material gap remains.)

## Assets and adversaries

Assets: DKG secret shares at rest, share metadata (epoch, index,
threshold, group public key), and the mapping share -> node identity.
Adversaries: (a) disk/backup thief with the share file but not the
node's other keys; (b) co-tenant/process with read access to the data
directory; (c) operator of a decommissioned node retaining an old
share ("stale share") after rotation/resharing; (d) network peer
replaying an old share or old epoch transcript.

## Requirements before closing item 3

1. **Encryption at rest**: shares stored only encrypted under a key
   that is not stored beside them (node identity key or operator
   passphrase/KMS), AEAD with the share metadata (epoch, index,
   threshold, group key id, nodeId) as associated data, so a share
   cannot be transplanted to another epoch/node undetected.
2. **Epoch binding + stale-share rejection**: every share carries its
   DKG epoch and transcript hash; verification/signing paths reject
   shares from non-current epochs fail-closed (no silent fallback to
   an older epoch), and resharing/rotation provably invalidates the
   previous epoch's shares for new operations.
3. **Zeroization and copies**: plaintext shares exist only in memory
   for the operation, are wiped after use, and are never written to
   logs, backups, snapshots, or the repository. Backup/restore of the
   encrypted share file must be tested, including refusal of a
   tampered or wrong-epoch restore.
4. **Threshold honesty**: compromise of fewer than threshold shares
   (including stale ones from prior epochs, if epochs share a secret)
   must not reconstruct; if resharing keeps the same secret, stale
   shares count toward the threshold forever and must be treated as
   live secrets, not garbage.
5. **Tests with real vectors**: stale-share rejection, tampered
   at-rest file, wrong-epoch restore, and below-threshold
   reconstruction failure, run against the actual DKG implementation
   and, for the historical material, the 3 old seeds — which must be
   supplied by the operator through a secure channel, never committed.

## What can be done without the seeds

This threat model, plus (when DKG code lands) unit tests with fresh
locally generated shares for requirements 1-4. What cannot be done:
proving the 3 historical shares are stale/invalid, or that no copy of
them remains usable. Until the operator supplies or attests
destruction of that material, item 3 stays open and canary/promotion
claims must not cite it as closed.
